// command grayloki serves the loki read api from graylog.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"grayloki/internal/config"
	"grayloki/internal/graylog"
	"grayloki/internal/identity"
	"grayloki/internal/lokiapi"
	"grayloki/internal/translate"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(ctx, logger); err != nil {
		fmt.Fprintln(os.Stderr, "grayloki:", err)
		os.Exit(1)
	}
}

// run is the composition root: configuration, identity, the graylog client
// and the loki routes on one mux behind the identity middleware.
func run(ctx context.Context, logger *slog.Logger) error {
	cfg, err := config.Load(os.LookupEnv)
	if err != nil {
		return err
	}
	verifier, err := identity.New(identity.Config{
		WorkloadHeader: cfg.WorkloadHeader,
		WorkloadSecret: []byte(cfg.WorkloadSecret.Reveal()),
		JWKSURL:        strings.TrimRight(cfg.GrafanaURL, "/") + "/api/signing-keys/keys",
		Issuer:         cfg.GrafanaIssuer,
		Audience:       cfg.GrafanaAudience,
		AllowedAuth:    cfg.AllowedAuth,
		LocalUsers:     cfg.LocalUsers,
		DenyUsers:      cfg.DenyUsers,
		Now:            time.Now,
		Client:         &http.Client{Timeout: 10 * time.Second},
		Logger:         logger,
	})
	if err != nil {
		return err
	}
	client := graylog.NewClient(cfg.GraylogURL, cfg.TrustedHeader, &http.Client{Timeout: time.Minute})

	mux := http.NewServeMux()
	queryOpts := lokiapi.QueryOptions{
		Model:  translate.Model{ServiceField: cfg.ServiceField, LabelFields: cfg.LabelFields, RowLineFilters: !cfg.LineSearch},
		Limits: translate.Limits{ScanLimit: cfg.ScanLimit, MaxBuckets: cfg.MaxBuckets},
		Logger: logger,
		Now:    time.Now,
	}
	lokiapi.RegisterQuery(mux, client, queryOpts)
	// tail sockets close with going-away once ctx ends.
	tails := lokiapi.RegisterTail(ctx, mux, client, lokiapi.TailOptions{QueryOptions: queryOpts, Poll: cfg.TailPoll, Lateness: cfg.TailLateness})
	lokiapi.RegisterStaticDiscovery(mux)
	lokiapi.RegisterMetadata(mux, client, lokiapi.MetadataOptions{Model: queryOpts.Model, Limits: queryOpts.Limits})

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           verifier.Middleware(logRequests(logger, mux)),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	logger.Info("grayloki listening", "addr", cfg.Listen)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		err := srv.Shutdown(shutdownCtx)
		// shutdown does not wait for hijacked connections.
		if werr := tails.Wait(shutdownCtx); werr != nil {
			logger.Warn("tail shutdown", "error", werr)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

// logRequests logs one line per authenticated request: the user, method,
// path, status and duration, and of the query only its length. Tokens,
// secrets and query text never reach the log.
func logRequests(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		principal, _ := identity.FromContext(r.Context())
		// the query handlers parse the form; other routes carry the query in the url.
		query := r.Form.Get("query")
		if r.Form == nil {
			query = r.URL.Query().Get("query")
		}
		logger.LogAttrs(r.Context(), slog.LevelInfo, "request",
			slog.String("login", principal.Login),
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.Int("status", rec.status),
			slog.Int("query_length", len(query)),
			slog.Duration("duration", time.Since(start)),
		)
	})
}

// statusRecorder keeps the response status; Unwrap lets http.ResponseController
// reach the connection, as a websocket upgrade needs.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
