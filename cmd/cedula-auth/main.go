// Command cedula-auth is a proof of concept: it authenticates the holder of
// a Uruguayan national ID card with a USB smart card reader. The card signs
// a random challenge after the holder types the PIN, and the program checks
// the signature and the certificate chain up to the national root.
package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/felicabrera/cedula-uy-auth-poc/internal/apdu"
	"github.com/felicabrera/cedula-uy-auth-poc/internal/challenge"
	"github.com/felicabrera/cedula-uy-auth-poc/internal/ias"
	"github.com/felicabrera/cedula-uy-auth-poc/internal/pcsc"
	"github.com/felicabrera/cedula-uy-auth-poc/internal/simcard"
	"github.com/felicabrera/cedula-uy-auth-poc/internal/verify"
)

// Official copies of the national root certificate (ACRN), published by
// the Unidad de Certificación Electrónica and by Agesic.
var acrnURLs = []string{
	"http://www.uce.gub.uy/acrn/acrn.cer",
	"http://www.agesic.gub.uy/acrn/acrn.cer",
}

const usage = `cedula-auth: authenticate with a Uruguayan ID card and a USB reader (proof of concept)

Usage:
  cedula-auth readers                 list connected smart card readers
  cedula-auth fetch-roots             download the national root certificate (ACRN) into ./trust
  cedula-auth info  [flags]           read the card's certificate and check its chain (no PIN)
  cedula-auth login [flags]           full check: PIN, card signs a challenge, verify everything

Flags for info and login:
  --reader NAME     use the reader whose name contains NAME
  --roots DIR       folder with trusted root certificates (default "trust")
  --show-id         show the holder's name and document number unmasked
  --no-network      skip downloading the issuer certificate and the revocation list
  --simulate        use a built-in simulated card instead of a reader

Advanced (login only):
  --key-ref HEX     private key reference for MSE SET (default 01)
  --alg HEX         algorithm reference for MSE SET (default 42: RSA, SHA-256, PKCS#1 v1.5)

Exit codes: 0 pass, 1 fail or error, 2 usage, 3 wrong PIN (stopped on purpose).
`

type options struct {
	reader    string
	roots     string
	showID    bool
	noNetwork bool
	simulate  bool
	keyRef    byte
	alg       byte
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "readers":
		err = cmdReaders()
	case "fetch-roots":
		err = cmdFetchRoots(os.Args[2:])
	case "info", "login":
		opts, perr := parseFlags(os.Args[1], os.Args[2:])
		if perr != nil {
			fmt.Fprintln(os.Stderr, perr)
			os.Exit(2)
		}
		err = run(os.Args[1] == "login", opts)
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		var wrong *ias.WrongPINError
		if errors.As(err, &wrong) {
			fail(err.Error())
			fmt.Println("Stopped after one failed attempt on purpose. Do not run login again unless you are sure of the PIN.")
			os.Exit(3)
		}
		fail(err.Error())
		os.Exit(1)
	}
}

func parseFlags(name string, args []string) (options, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	var o options
	var keyRef, alg string
	fs.StringVar(&o.reader, "reader", "", "")
	fs.StringVar(&o.roots, "roots", "trust", "")
	fs.BoolVar(&o.showID, "show-id", false, "")
	fs.BoolVar(&o.noNetwork, "no-network", false, "")
	fs.BoolVar(&o.simulate, "simulate", false, "")
	fs.StringVar(&keyRef, "key-ref", "01", "")
	fs.StringVar(&alg, "alg", "42", "")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	k, err := strconv.ParseUint(strings.TrimPrefix(keyRef, "0x"), 16, 8)
	if err != nil {
		return o, fmt.Errorf("--key-ref: %w", err)
	}
	a, err := strconv.ParseUint(strings.TrimPrefix(alg, "0x"), 16, 8)
	if err != nil {
		return o, fmt.Errorf("--alg: %w", err)
	}
	o.keyRef, o.alg = byte(k), byte(a)
	return o, nil
}

func cmdReaders() error {
	readers, err := pcsc.ListReaders()
	if err != nil {
		return err
	}
	if len(readers) == 0 {
		fmt.Println("No smart card readers found. Plug in the USB reader.")
		return nil
	}
	for _, r := range readers {
		fmt.Println(r)
	}
	return nil
}

func cmdFetchRoots(args []string) error {
	fs := flag.NewFlagSet("fetch-roots", flag.ContinueOnError)
	dir := fs.String("dir", "trust", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var first []byte
	for _, u := range acrnURLs {
		b, err := verify.Fetch(u)
		if err != nil {
			return fmt.Errorf("downloading the root certificate: %w", err)
		}
		if first == nil {
			first = b
		} else if string(first) != string(b) {
			return errors.New("the two official copies of the root certificate differ; not saving anything")
		}
		fmt.Printf("Downloaded %s\n", u)
	}
	certs, err := verify.ParseCerts(first)
	if err != nil || len(certs) != 1 {
		return fmt.Errorf("the downloaded file is not a single certificate: %v", err)
	}
	c := certs[0]
	if !c.IsCA {
		return errors.New("the downloaded certificate is not a CA certificate")
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		return err
	}
	path := *dir + "/acrn.cer"
	if err := os.WriteFile(path, c.Raw, 0o644); err != nil {
		return err
	}
	sum := sha256.Sum256(c.Raw)
	fmt.Printf("Saved %s\n  subject: %s\n  valid:   %s to %s\n  SHA-256: %s\n",
		path, c.Subject, c.NotBefore.Format(time.DateOnly), c.NotAfter.Format(time.DateOnly), colonHex(sum[:]))
	fmt.Println("Both official copies matched. Compare the SHA-256 with the one shown by your browser or the UCE if you want an independent check.")
	return nil
}

func run(login bool, o options) error {
	var t apdu.Transmitter
	var roots []*x509.Certificate
	var extraIntermediates []*x509.Certificate

	if o.simulate {
		sim, err := simcard.New()
		if err != nil {
			return err
		}
		sim.T0 = true
		t = sim
		roots = []*x509.Certificate{sim.Root}
		extraIntermediates = []*x509.Certificate{sim.Intermediate}
		o.noNetwork = true
		warn("SIMULATED CARD: no reader is used and the result proves nothing about a real card.")
		if login {
			fmt.Printf("  The simulated card's PIN is %s and it allows %d tries.\n", simcard.PIN, simcard.MaxTries)
		}
	} else {
		var err error
		loaded, err := verify.LoadCertDir(o.roots)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		// Only self-signed certificates are trust anchors. Anything else in
		// the folder (for example the Ministerio del Interior CA) is used as
		// an intermediate, so the chain must still reach the national root.
		roots, extraIntermediates = verify.SplitRoots(loaded)
		if len(roots) == 0 {
			warn(fmt.Sprintf("No trusted roots in %q: the chain cannot be checked. Run \"cedula-auth fetch-roots\" first.", o.roots))
		}
		step("Connecting to the reader")
		s, err := pcsc.Open(o.reader, 20*time.Second)
		if err != nil {
			return err
		}
		defer s.Close()
		ok(fmt.Sprintf("Reader: %s", s.Reader))
		t = s
	}

	card := &ias.Card{T: t}
	step("Selecting the identification application (IAS)")
	if err := card.SelectIAS(); err != nil {
		return fmt.Errorf("%w. Is this a Uruguayan ID card with a chip, inserted chip first?", err)
	}
	ok("IAS application found")

	step("Reading the holder certificate from the card")
	der, err := card.ReadFile(ias.FileCertificate)
	if err != nil {
		return err
	}
	certs, err := x509.ParseCertificates(der)
	if err != nil || len(certs) == 0 {
		return fmt.Errorf("the certificate file could not be parsed (%d bytes): %v", len(der), err)
	}
	leaf := certs[0]
	ok("Certificate read")
	printCert(leaf, o.showID)

	now := time.Now()
	chainOK := checkChain(leaf, extraIntermediates, roots, now, o.noNetwork)

	if !login {
		fmt.Println()
		if chainOK {
			pass("Card certificate is valid and chains to a trusted root. No PIN was used.")
			return nil
		}
		return errors.New("the certificate could not be validated (see above). No PIN was used")
	}

	// PIN handling: never stored, never retried.
	step("Checking how many PIN tries are left (no PIN is sent)")
	tries, verified, known, err := card.PINTriesLeft()
	if err != nil {
		return err
	}
	if err := ias.SafeToTry(tries, verified, known); err != nil {
		return err
	}
	ok(fmt.Sprintf("PIN tries left: %d", tries))
	fmt.Println("  A wrong PIN uses one try. When they run out the card is blocked and only DNIC can unblock it.")
	fmt.Println("  This tool tries the PIN once and stops on any error.")

	pin, err := readPIN()
	if err != nil {
		return err
	}
	if len(pin) == 0 {
		return errors.New("cancelled: no PIN entered, nothing was sent to the card")
	}
	step("Verifying the PIN on the card")
	if err := card.VerifyPIN(pin); err != nil { // VerifyPIN wipes pin
		return err
	}
	ok("PIN accepted by the card")

	step("Asking the card to sign a fresh challenge")
	ch, err := challenge.New(now)
	if err != nil {
		return err
	}
	fmt.Printf("  Challenge:\n%s", indent(string(ch.Message), "    "))
	sig, err := card.SignSHA256(ch.Digest[:], o.keyRef, o.alg)
	if err != nil {
		return fmt.Errorf("%w. If this is 6A88 or 6A80, the key or algorithm reference may differ on this card model (see README, \"If signing fails\")", err)
	}
	ok(fmt.Sprintf("Card returned a %d-byte signature", len(sig)))

	step("Verifying the signature with the certificate's public key")
	if err := verify.Signature(leaf, ch.Digest[:], sig); err != nil {
		return fmt.Errorf("signature does not verify: %w", err)
	}
	ok("Signature is valid: the card holds the private key of this certificate")

	fmt.Println()
	if !chainOK {
		return errors.New("PIN and signature worked, but the certificate chain could not be validated (see above)")
	}
	pass("The card proved possession of the key after the PIN, and the certificate chains to a trusted root.")
	return nil
}

func checkChain(leaf *x509.Certificate, extra, roots []*x509.Certificate, now time.Time, noNetwork bool) bool {
	step("Checking validity dates")
	good := true
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		bad(fmt.Sprintf("Certificate is outside its validity period (%s to %s)", leaf.NotBefore.Format(time.DateOnly), leaf.NotAfter.Format(time.DateOnly)))
		good = false
	} else {
		ok(fmt.Sprintf("Valid until %s", leaf.NotAfter.Format(time.DateOnly)))
	}

	intermediates := append([]*x509.Certificate(nil), extra...)
	if !noNetwork && len(leaf.IssuingCertificateURL) > 0 {
		step("Downloading the issuer certificate named in the card certificate")
		ics, errs := verify.IntermediatesFromAIA(leaf)
		for _, e := range errs {
			warn(e.Error())
		}
		if len(ics) > 0 {
			ok(fmt.Sprintf("Issuer: %s", ics[0].Subject.CommonName))
		}
		intermediates = append(intermediates, ics...)
	}

	step("Checking the certificate chain up to the trusted root")
	chains, err := verify.Chain(leaf, intermediates, roots, now)
	if err != nil {
		bad(err.Error())
		return false
	}
	path := make([]string, 0, len(chains[0]))
	for _, c := range chains[0][1:] {
		path = append(path, c.Subject.CommonName)
	}
	ok("Chain: card → " + strings.Join(path, " → "))

	if noNetwork {
		warn("Revocation not checked (--no-network or simulated card)")
		return good
	}
	step("Checking the revocation list (CRL)")
	issuer := chains[0][1]
	st, err := verify.CheckCRL(leaf, issuer, now)
	switch st {
	case verify.RevocationGood:
		ok("Not revoked")
	case verify.RevocationRevoked:
		bad("The certificate is REVOKED")
		good = false
	default:
		warn(fmt.Sprintf("Revocation status unknown: %v", err))
	}
	return good
}

func printCert(c *x509.Certificate, showID bool) {
	name, id := c.Subject.CommonName, c.Subject.SerialNumber
	if !showID {
		name, id = maskName(name), maskID(id)
	}
	fmt.Printf("  Holder:   %s\n  Document: %s\n  Issuer:   %s\n", name, id, c.Issuer.CommonName)
	if !showID {
		fmt.Println("  (masked; use --show-id to see them in full. Nothing is saved.)")
	}
}

func maskName(s string) string {
	parts := strings.Fields(s)
	for i, p := range parts {
		r := []rune(p)
		parts[i] = string(r[0]) + "."
	}
	return strings.Join(parts, " ")
}

func maskID(s string) string {
	r := []rune(s)
	digits := 0
	for _, c := range r {
		if c >= '0' && c <= '9' {
			digits++
		}
	}
	seen := 0
	for i, c := range r {
		if c >= '0' && c <= '9' {
			seen++
			if seen <= digits-2 {
				r[i] = '•'
			}
		}
	}
	return string(r)
}

func readPIN() ([]byte, error) {
	fmt.Print("\n  Type the card PIN (hidden, Enter on empty to cancel): ")
	if term.IsTerminal(int(os.Stdin.Fd())) {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		return b, err
	}
	// Non-interactive input (tests, pipes). Still never echoed or stored.
	line, err := bufio.NewReader(os.Stdin).ReadBytes('\n')
	fmt.Println()
	if err != nil && len(line) == 0 {
		return nil, nil
	}
	return []byte(strings.TrimRight(string(line), "\r\n")), nil
}

func colonHex(b []byte) string {
	s := make([]string, len(b))
	for i, x := range b {
		s[i] = fmt.Sprintf("%02X", x)
	}
	return strings.Join(s, ":")
}

func indent(s, pre string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return pre + strings.Join(lines, "\n"+pre) + "\n"
}

func step(s string) { fmt.Printf("\n→ %s\n", s) }
func ok(s string)   { fmt.Printf("  ✔ %s\n", s) }
func bad(s string)  { fmt.Printf("  ✘ %s\n", s) }
func warn(s string) { fmt.Printf("  ! %s\n", s) }
func pass(s string) { fmt.Printf("RESULT: PASS. %s\n", s) }
func fail(s string) { fmt.Printf("\nRESULT: FAIL. %s\n", s) }
