// Package pcsc connects to a smart card reader through PC/SC (the
// PCSC.framework that ships with macOS, pcsc-lite on Linux, WinSCard on
// Windows).
package pcsc

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ebfe/scard"
)

// Session is an open connection to a card in a reader.
type Session struct {
	ctx    *scard.Context
	card   *scard.Card
	Reader string
	ATR    []byte
}

// ListReaders returns the names of the connected readers.
func ListReaders() ([]string, error) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		return nil, fmt.Errorf("could not reach the PC/SC service: %w", err)
	}
	defer ctx.Release()
	readers, err := ctx.ListReaders()
	if errors.Is(err, scard.ErrNoReadersAvailable) {
		return nil, nil
	}
	return readers, err
}

// Open picks a reader (the first whose name contains match, or the only
// one), waits up to wait for a card, connects and starts a transaction so
// no other program talks to the card while we use it.
func Open(match string, wait time.Duration) (*Session, error) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		return nil, fmt.Errorf("could not reach the PC/SC service: %w", err)
	}
	readers, err := ctx.ListReaders()
	if err != nil && !errors.Is(err, scard.ErrNoReadersAvailable) {
		ctx.Release()
		return nil, err
	}
	if len(readers) == 0 {
		ctx.Release()
		return nil, errors.New("no smart card reader found: plug in the USB reader and try again")
	}

	var reader string
	switch {
	case match != "":
		for _, r := range readers {
			if strings.Contains(strings.ToLower(r), strings.ToLower(match)) {
				reader = r
				break
			}
		}
		if reader == "" {
			ctx.Release()
			return nil, fmt.Errorf("no reader matches %q (found: %s)", match, strings.Join(readers, ", "))
		}
	case len(readers) == 1:
		reader = readers[0]
	default:
		ctx.Release()
		return nil, fmt.Errorf("several readers found, pick one with --reader: %s", strings.Join(readers, ", "))
	}

	states := []scard.ReaderState{{Reader: reader, CurrentState: scard.StateUnaware}}
	deadline := time.Now().Add(wait)
	for {
		if err := ctx.GetStatusChange(states, 500*time.Millisecond); err != nil && !errors.Is(err, scard.ErrTimeout) {
			ctx.Release()
			return nil, err
		}
		if states[0].EventState&scard.StatePresent != 0 {
			break
		}
		if time.Now().After(deadline) {
			ctx.Release()
			return nil, fmt.Errorf("no card in %q: insert the ID card (chip facing the contacts) and try again", reader)
		}
		states[0].CurrentState = states[0].EventState
	}

	card, err := ctx.Connect(reader, scard.ShareShared, scard.ProtocolAny)
	if err != nil {
		ctx.Release()
		return nil, fmt.Errorf("could not connect to the card: %w", err)
	}
	if err := card.BeginTransaction(); err != nil {
		card.Disconnect(scard.LeaveCard)
		ctx.Release()
		return nil, fmt.Errorf("could not lock the card for this session: %w", err)
	}
	s := &Session{ctx: ctx, card: card, Reader: reader}
	if st, err := card.Status(); err == nil {
		s.ATR = st.Atr
	}
	return s, nil
}

// Transmit implements apdu.Transmitter.
func (s *Session) Transmit(cmd []byte) ([]byte, error) {
	return s.card.Transmit(cmd)
}

// Close ends the transaction and resets the card, so the verified PIN
// state does not outlive this program.
func (s *Session) Close() {
	if s.card != nil {
		s.card.EndTransaction(scard.ResetCard)
		s.card.Disconnect(scard.ResetCard)
	}
	if s.ctx != nil {
		s.ctx.Release()
	}
}
