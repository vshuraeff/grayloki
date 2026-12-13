package lokiapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"grayloki/internal/engine"
	"grayloki/internal/graylog"
	"grayloki/internal/identity"
	"grayloki/internal/logql"
	"grayloki/internal/lokiapi/wire"
	"grayloki/internal/translate"
)

// QueryOptions configures the query endpoints. Model carries the service and
// label fields; field types are read per request as the user.
type QueryOptions struct {
	Model  translate.Model
	Limits translate.Limits
	Logger *slog.Logger
	Now    func() time.Time
}

// queryPageSize is the most Graylog rows one search request asks for.
const queryPageSize = 1000

type queryAPI struct {
	rowScanner
	client *graylog.Client
	model  translate.Model
	limits translate.Limits
	logger *slog.Logger
	now    func() time.Time
}

// RegisterQuery registers query, query_range and status/buildinfo on mux. The
// caller wraps mux in identity middleware; handlers read the user with
// identity.FromContext and query Graylog as Principal.Login.
func RegisterQuery(mux *http.ServeMux, client *graylog.Client, opts QueryOptions) {
	newQueryAPI(client, opts).register(mux)
}

func newQueryAPI(client *graylog.Client, opts QueryOptions) *queryAPI {
	api := &queryAPI{
		rowScanner: newRowScanner(client),
		client:     client,
		model:      opts.Model,
		limits:     opts.Limits,
		logger:     opts.Logger,
		now:        opts.Now,
	}
	if api.logger == nil {
		api.logger = slog.New(slog.DiscardHandler)
	}
	if api.now == nil {
		api.now = time.Now
	}
	return api
}

func (api *queryAPI) register(mux *http.ServeMux) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		mux.HandleFunc(method+" /loki/api/v1/query", func(w http.ResponseWriter, r *http.Request) { api.serve(w, r, true) })
		mux.HandleFunc(method+" /loki/api/v1/query_range", func(w http.ResponseWriter, r *http.Request) { api.serve(w, r, false) })
	}
	mux.HandleFunc("GET /loki/api/v1/status/buildinfo", serveQueryBuildInfo)
}

func serveQueryBuildInfo(w http.ResponseWriter, r *http.Request) {
	if err := wire.WriteJSON(w, wire.BuildInfoResponse{Version: wire.BuildVersion}); err != nil {
		slog.DebugContext(r.Context(), "write buildinfo response", "error", err)
	}
}

func (a *queryAPI) serve(w http.ResponseWriter, r *http.Request, instant bool) {
	principal, ok := identity.FromContext(r.Context())
	if !ok {
		a.writeQueryError(w, r, graylog.ErrUnauthenticated)
		return
	}
	if err := r.ParseForm(); err != nil {
		a.writeQueryError(w, r, &queryParamError{msg: "invalid request parameters"})
		return
	}
	var (
		req queryRequest
		err error
	)
	if instant {
		req, err = parseInstantQuery(r.Form, a.now())
	} else {
		req, err = parseRangeQuery(r.Form, a.now())
	}
	if err != nil {
		a.writeQueryError(w, r, err)
		return
	}
	req.partialSeries = fromLogsDrilldown(r.Header.Get("X-Query-Tags"))
	expr, err := logql.ParseExpr(req.query)
	if err != nil {
		a.writeQueryError(w, r, err)
		return
	}
	var response wire.QueryResponse
	switch expr := expr.(type) {
	case *logql.LogSelectorExpr:
		if instant {
			a.writeQueryError(w, r, &queryParamError{msg: "log queries are not supported as an instant query type, please change your query to a range query type"})
			return
		}
		response, err = a.logs(r.Context(), principal.Login, expr, req, wire.ParseEncodingFlags(r.Header.Get(wire.EncodingFlagsHeader)))
	case logql.SampleExpr:
		response, err = a.metric(r.Context(), principal.Login, expr, req)
	default:
		err = &queryParamError{msg: "unsupported query"}
	}
	if err != nil {
		a.writeQueryError(w, r, err)
		return
	}
	if err := wire.WriteJSON(w, response); err != nil {
		a.logger.DebugContext(r.Context(), "write query response", "path", r.URL.Path, "error", err)
	}
}

// writeQueryError answers with Loki's plain-text error shape. Client errors
// echo query text, so only upstream failures are logged, and never with a body.
func (a *queryAPI) writeQueryError(w http.ResponseWriter, r *http.Request, err error) {
	status, message := queryErrorStatus(err)
	if status == http.StatusBadGateway {
		a.logger.ErrorContext(r.Context(), "graylog request failed", "path", r.URL.Path, "error", err)
	}
	if werr := wire.WriteError(w, status, message); werr != nil {
		a.logger.DebugContext(r.Context(), "write query error", "path", r.URL.Path, "error", werr)
	}
}

func queryErrorStatus(err error) (int, string) {
	var (
		parseErr    *logql.ParseError
		planErr     *translate.QueryError
		limitErr    *translate.LimitError
		engineErr   *engine.QueryError
		paramErr    *queryParamError
		pipelineErr *queryPipelineError
	)
	switch {
	case errors.As(err, &parseErr), errors.As(err, &planErr), errors.As(err, &limitErr),
		errors.As(err, &engineErr), errors.As(err, &paramErr), errors.As(err, &pipelineErr):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, graylog.ErrUnauthenticated):
		return http.StatusUnauthorized, "unauthorized"
	case errors.Is(err, context.Canceled):
		// nginx's client-closed status, as loki answers a cancelled request.
		return 499, "request cancelled"
	default:
		return http.StatusBadGateway, "upstream request failed"
	}
}

// userModel reads the user's readable streams and field types for one request;
// nothing is cached across requests.
func (a *queryAPI) userModel(ctx context.Context, login string) (translate.Model, error) {
	model := a.model
	var err error
	if model.Streams, err = a.client.Streams(ctx, login); err != nil {
		return translate.Model{}, err
	}
	if model.Streams == nil {
		// no readable stream, which is not the same as an unknown list.
		model.Streams = []graylog.Stream{}
	}
	if model.FieldTypes, err = a.client.Fields(ctx, login); err != nil {
		return translate.Model{}, err
	}
	return model, nil
}
