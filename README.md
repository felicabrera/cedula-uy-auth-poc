# cedula-uy-auth-poc

Proof of concept: authenticate the holder of a **Uruguayan national ID card** (cédula de identidad con chip) with a USB smart card reader, the card's PIN and its built-in certificate.

The holder inserts the card and types the PIN. The card signs a fresh random challenge with its private key, and the program checks that signature against the certificate stored on the card, then checks the certificate chain up to Uruguay's national root CA (ACRN), its validity dates and its revocation list.

It is part of the research for [ÁGORA](https://github.com/felicabrera/agora), an auditable voting platform for Uruguayan organizations, and answers one question: *can we authenticate a voter with the cédula and its PIN, without going through ID Uruguay?*

> **Status: proof of concept.** On 15/12/2026 it ran end to end on a Mac with an ACS CCID USB reader, on the Agesic specimen card (current format) and on a real card of the previous format: PIN accepted, signature valid, chain up to the ACRN, not revoked. See [Known unknowns](#known-unknowns).

## Read this before using a real card

**A wrong PIN uses up one try. When the tries run out, the card is blocked and only DNIC can unblock it.** The number of tries is not the same on every card (one card we tested reported 5), so do not assume a number: the tool reads it from the card and shows it before asking for the PIN.

This tool is built to never cause that:

- It **never stores, logs, hardcodes or pre-fills a PIN.** You type it at a hidden prompt; it is wiped from memory right after it is sent to the card.
- **Before asking for the PIN it reads the try counter** from the card (without sending a PIN) and shows how many tries are left.
- It **refuses to try if only one try is left**, and refuses if the card does not report its counter.
- It **sends the PIN exactly once** and **stops on any failure**. It never retries. Running it again is your decision.
- `info` never uses the PIN at all. Run it first.

If you are not sure of the PIN, do not run `login`.

## What you need (macOS)

- A Mac (Apple silicon or Intel).
- A USB contact smart card reader. Any standard CCID reader works with the PC/SC service built into macOS, including the one Agesic hands out. **No Agesic or vendor middleware is needed**: the program talks to the chip directly.
- Xcode Command Line Tools and Go 1.26 or newer.
- A Uruguayan ID card with a chip and an adult certificate (any model from 2015 on).

## Run it on your Mac

1. Install the tools (once):

   ```sh
   xcode-select --install
   brew install go
   ```

2. Get the code and build it:

   ```sh
   git clone https://github.com/felicabrera/cedula-uy-auth-poc.git
   cd cedula-uy-auth-poc
   go build -o cedula-auth ./cmd/cedula-auth
   ```

3. (Optional) See the whole flow with the simulated card, no reader needed:

   ```sh
   ./cedula-auth login --simulate
   ```

   The simulated card prints its own test PIN. Nothing about a real card is involved.

4. Plug in the reader and check that macOS sees it:

   ```sh
   ./cedula-auth readers
   ```

5. Download the national root certificate (once). It fetches both official copies (UCE and Agesic), refuses to save anything if they differ, and prints the SHA-256 fingerprint:

   ```sh
   ./cedula-auth fetch-roots
   ```

6. Insert the card, chip first, and read it **without the PIN**:

   ```sh
   ./cedula-auth info
   ```

   If macOS offers to pair the smart card with your user account, dismiss it; it is not needed.

7. Full check **with the PIN** (read the safety section first):

   ```sh
   ./cedula-auth login
   ```

### What success looks like

`info` ends with:

```
RESULT: PASS. Card certificate is valid and chains to a trusted root. No PIN was used.
```

`login` ends with:

```
  ✔ PIN accepted by the card
  ✔ Card returned a 256-byte signature
  ✔ Signature is valid: the card holds the private key of this certificate
RESULT: PASS. The card proved possession of the key after the PIN, and the certificate chains to a trusted root.
```

Any other ending is a failure, and the line before it says which step failed. Exit codes: `0` pass, `1` failure or error, `2` bad usage, `3` wrong PIN (stopped on purpose).

The holder's name and document number are **masked** in the output (`--show-id` shows them in full). Keep them masked if you paste the output anywhere.

### Options

| Flag | Meaning |
| --- | --- |
| `--reader NAME` | Use the reader whose name contains `NAME` (when several are connected). |
| `--roots DIR` | Folder with trusted certificates (default `trust`). Self-signed ones are roots; any other certificate there is used as an intermediate. |
| `--no-network` | Do not download the issuer certificate or the revocation list. |
| `--show-id` | Show the holder's name and document number unmasked. |
| `--simulate` | Use the built-in simulated card. |
| `--key-ref HEX` / `--alg HEX` | Advanced: key and algorithm references for signing (defaults `01` and `42`). |

## How it works

Over the contact interface the card needs no secure channel (PACE is only used over NFC). The program sends these ISO 7816 commands. The PIN, file and read commands and the algorithm codes come from Agesic's public [APDU guide](https://www.gub.uy/agencia-gobierno-electronico-sociedad-informacion-conocimiento/comunicacion/publicaciones/desarrollo-seguro/desarrollo-seguro/guia-uso-cedula-identidad-digital); the select, signing environment and signature bytes also appear in the Overactive write-up listed under References. The file select follows standard ISO 7816-4.

| Step | Command |
| --- | --- |
| Select the IAS application | `00 A4 04 00 0C A0 00 00 00 18 40 00 00 01 63 42 00 00` |
| Select the certificate file `B001` and read it | `00 A4 00 00 02 B0 01 00`, then `00 B0 <offset> FF` in 255-byte chunks |
| Read the PIN try counter (no PIN sent) | `00 20 00 11` → `63 Cx` means *x* tries left |
| Verify the PIN (once) | `00 20 00 11 0C` + PIN in ASCII, zero-padded to 12 bytes |
| Set the signing environment | `00 22 41 B6 06 84 01 01 80 01 42` (key 01, RSA SHA-256 PKCS#1 v1.5) |
| Send the challenge hash | `00 2A 90 A0 22 90 20` + SHA-256 |
| Compute the signature | `00 2A 9E 9A 00` → 256-byte RSA signature |

The challenge is never an opaque hash: it is a readable message that starts with a fixed prefix, says what it is for, and carries a timestamp and 32 random bytes:

```
AGORA-AUTH-POC/v1
purpose=authentication
issued=2026-12-15T01:30:31Z
nonce=8cd2a447...
```

The card's key is the same one used for advanced electronic signatures, so a verifier must never ask it to sign a bare digest chosen by a server: with a fixed, explicit format, a login signature cannot be passed off as a signature on a document.

The program then verifies the RSA signature with the certificate's public key, builds the chain (downloading the issuer certificate named in the card's certificate), checks it against the ACRN root, and checks the revocation list named in the certificate.

## Known unknowns

- **Key and algorithm references** for signing (`01` and `42`) come from public sources. They worked on both cards tested so far. If signing fails with `6A88` or `6A80` on another model, try `--alg 02` or another `--key-ref`. A failed signing step does not use a PIN try.
- **Other cards.** It has been tried on two cards so far, one of each format. If another card fails, the program reports exactly which step.
- **Whether the issuer certificate is reachable** from the link inside the card's certificate. It was on the card tested. If it is not, put the Ministerio del Interior CA certificate in `trust/`.
- **The revocation list is large.** The Ministerio del Interior CRL was about 13 MB with more than 250,000 entries in December 2026, so the check downloads it on every run and can take a few seconds. Downloads are capped at 64 MB; a bigger file is reported as unchecked instead of being cut, because a cut list fails to parse.

## Privacy

Nothing read from the card is written to disk. Do not commit certificates or output from real cards; `.gitignore` already excludes certificate files and `trust/`. The tests use a simulated card with a throwaway PKI generated at run time.

## Development

```sh
go test ./...                 # unit tests, including the full flow on the simulated card
go vet ./...
./cedula-auth login --simulate
```

Layout:

- `cmd/cedula-auth`: the command-line program.
- `internal/apdu`: ISO 7816 command building, T=0 `61xx`/`6Cxx` handling.
- `internal/ias`: the card's IAS application (select, read, PIN, sign).
- `internal/pcsc`: PC/SC reader access.
- `internal/challenge`: the challenge format.
- `internal/verify`: signature, chain and revocation checks.
- `internal/simcard`: a simulated card for tests and demos.

Linux needs `libpcsclite-dev` and the `pcscd` service. Windows uses WinSCard and should work, but is untested.

## References

- Agesic, [Guía de uso de Cédula de Identidad con chip a través de APDU](https://www.gub.uy/agencia-gobierno-electronico-sociedad-informacion-conocimiento/comunicacion/publicaciones/desarrollo-seguro/desarrollo-seguro/guia-uso-cedula-identidad-digital).
- Unidad de Certificación Electrónica, [Autoridad Certificadora Raíz Nacional](https://www.gub.uy/unidad-certificacion-electronica/comunicacion/publicaciones/autoridad-certificadora-raiz-nacional) (root certificate and CRL).
- Unidad de Certificación Electrónica, Política de Certificación, Persona Física, v2.0.
- Overactive, [Firma electrónica en Uruguay: cómo leer el documento electrónico](https://medium.com/overactive/firma-digital-uruguay-c74ab12e586).

---

## En español

Prueba de concepto para autenticar al titular de una **cédula uruguaya con chip** con un lector USB y el PIN: la cédula firma un desafío al azar y el programa verifica la firma, la cadena del certificado hasta la ACRN, la vigencia y la lista de revocación. Es parte de la investigación de ÁGORA.

**Cuidado con el PIN.** Cada PIN incorrecto gasta un intento y, cuando se terminan, la cédula queda bloqueada hasta ir a la DNIC (la cantidad de intentos cambia según la cédula, el programa la lee y la muestra). El programa nunca guarda ni completa el PIN, muestra los intentos que quedan antes de pedirlo, no lo intenta si queda uno solo y se detiene ante el primer error. `info` no usa el PIN.

Pasos en la Mac: instalar las herramientas (`xcode-select --install` y `brew install go`), compilar con `go build -o cedula-auth ./cmd/cedula-auth`, y después `./cedula-auth readers`, `./cedula-auth fetch-roots`, `./cedula-auth info` y, por último, `./cedula-auth login`. Funcionó si termina con `RESULT: PASS`. No hace falta instalar software de Agesic ni del fabricante del lector.
