package graylog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

func TestSessionBrokerDeduplicatesByLogin(t *testing.T) {
	var aliceCalls, bobCalls atomic.Int32
	aliceStarted := make(chan struct{})
	releaseAlice := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Remote-User") {
		case "alice":
			n := aliceCalls.Add(1)
			if n == 1 {
				close(aliceStarted)
				select {
				case <-releaseAlice:
				case <-r.Context().Done():
					return
				}
			}
			fmt.Fprintf(w, `{"is_valid":true,"session_id":"fake-alice-%d"}`, n)
		case "bob":
			fmt.Fprintf(w, `{"is_valid":true,"session_id":"fake-bob-%d"}`, bobCalls.Add(1))
		default:
			io.WriteString(w, `{"is_valid":false}`)
		}
	}))
	t.Cleanup(server.Close)
	broker := NewSessionBroker(server.URL, "", server.Client())

	var group sync.WaitGroup
	for range 16 {
		group.Go(func() {
			id, err := broker.Get(t.Context(), "alice")
			if err != nil || id != "fake-alice-1" {
				t.Error("alice got an unexpected session")
			}
		})
	}
	<-aliceStarted
	bob, err := broker.Get(t.Context(), "bob")
	close(releaseAlice)
	group.Wait()
	if err != nil || bob != "fake-bob-1" {
		t.Fatal("bob's independent session lookup failed")
	}
	if aliceCalls.Load() != 1 || bobCalls.Load() != 1 {
		t.Fatalf("session lookups = alice %d, bob %d; want 1 each", aliceCalls.Load(), bobCalls.Load())
	}

	broker.Invalidate("alice")
	alice, err := broker.Get(t.Context(), "alice")
	if err != nil || alice != "fake-alice-2" {
		t.Fatal("alice did not get a replacement session")
	}
	bob, err = broker.Get(t.Context(), "bob")
	if err != nil || bob != "fake-bob-1" || bobCalls.Load() != 1 {
		t.Fatal("invalidating alice changed bob's cached session")
	}
	for range 2 {
		id, err := broker.Get(t.Context(), "unknown")
		if !errors.Is(err, ErrUnauthenticated) || id != "" {
			t.Fatalf("invalid session: got %v, want ErrUnauthenticated", err)
		}
	}
}

func TestSessionBrokerInvalidatesPendingLookup(t *testing.T) {
	var calls atomic.Int32
	inFlight := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			close(inFlight)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		fmt.Fprintf(w, `{"is_valid":true,"session_id":"fake-session-%d"}`, n)
	}))
	t.Cleanup(server.Close)
	broker := NewSessionBroker(server.URL, "", server.Client())

	result := make(chan string, 1)
	go func() {
		id, err := broker.Get(t.Context(), "alice")
		if err != nil {
			t.Error(err)
		}
		result <- id
	}()
	<-inFlight
	broker.Invalidate("alice")
	id, err := broker.Get(t.Context(), "alice")
	close(release)
	if err != nil || id != "fake-session-2" {
		t.Fatal("replacement session could not be issued")
	}
	if old := <-result; old != id || calls.Load() != 2 {
		t.Fatal("an invalidated lookup returned its obsolete session")
	}
}

func TestSessionBrokerCanceledInitiator(t *testing.T) {
	var calls atomic.Int32
	inFlight := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(inFlight)
			<-r.Context().Done()
			return
		}
		io.WriteString(w, `{"is_valid":true,"session_id":"fake-session-2"}`)
	}))
	t.Cleanup(server.Close)
	broker := NewSessionBroker(server.URL, "", server.Client())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	canceled := make(chan error, 1)
	go func() {
		_, err := broker.Get(ctx, "alice")
		canceled <- err
	}()
	<-inFlight
	result := make(chan error, 1)
	go func() {
		id, err := broker.Get(t.Context(), "alice")
		if err == nil && id != "fake-session-2" {
			err = errors.New("waiter got an unexpected session")
		}
		result <- err
	}()
	cancel()
	if err := <-canceled; !errors.Is(err, context.Canceled) {
		t.Errorf("canceled caller got %v, want context.Canceled", err)
	}
	if err := <-result; err != nil {
		t.Error(err)
	}
}
