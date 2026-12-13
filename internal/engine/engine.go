package engine

import (
	"context"
	"fmt"
	"sort"
	"time"

	"grayloki/internal/logql"
)

// MaxSteps is the most evaluation steps of one range query, the resolution
// limit of Loki's query frontend.
const MaxSteps = 11000

// sample is one element of an instant vector inside the evaluator.
type sample struct {
	labels Labels
	key    string
	v      float64
}

// vector is an instant vector sorted by key, with unique keys.
type vector []sample

type evaluator struct {
	ctx   context.Context
	src   Source
	start time.Time
	step  time.Duration
	steps int
}

// Evaluate evaluates a metric expression at start+k*step for k from 0 while
// the time does not pass end. With step 0 and start equal to end the query is
// instant and the result is a vector (a scalar for a bare number); otherwise it
// is a range query and the result is a matrix. A constructor failure of the
// query is a *QueryError; errors of the Source are returned unchanged.
func Evaluate(ctx context.Context, expr logql.Expr, start, end time.Time, step time.Duration, src Source) (Result, error) {
	sampleExpr, ok := expr.(logql.SampleExpr)
	if !ok {
		return Result{}, &QueryError{Msg: "a log selector is not a metric query"}
	}
	instant := step == 0 && start.Equal(end)
	steps := 1
	if !instant {
		if step <= 0 {
			return Result{}, &QueryError{Msg: "step must be positive for a range query"}
		}
		if end.Before(start) {
			return Result{}, &QueryError{Msg: "end timestamp must not be before start time"}
		}
		n := end.Sub(start)/step + 1
		if n > MaxSteps {
			return Result{}, &QueryError{Msg: fmt.Sprintf("exceeded maximum resolution of %d points per timeseries. Try decreasing the query resolution (?step=XX)", MaxSteps)}
		}
		steps = int(n)
	}
	ev := &evaluator{ctx: ctx, src: src, start: start, step: step, steps: steps}

	if lit, ok := sampleExpr.(*logql.LiteralExpr); ok {
		if instant {
			return Result{Type: ResultScalar, Scalar: Sample{T: start, V: lit.Value}}, nil
		}
		return ev.matrix(ev.constant(lit.Value)), nil
	}
	vecs, err := ev.eval(sampleExpr)
	if err != nil {
		return Result{}, err
	}
	if instant {
		out := make([]VectorSample, len(vecs[0]))
		for i, s := range vecs[0] {
			out[i] = VectorSample{Metric: s.labels, Sample: Sample{T: start, V: s.v}}
		}
		return Result{Type: ResultVector, Vector: out}, nil
	}
	return ev.matrix(vecs), nil
}

// at returns the evaluation time of step k.
func (ev *evaluator) at(k int) time.Time { return ev.start.Add(time.Duration(k) * ev.step) }

// constant is vector(v): one series with no labels at every step.
func (ev *evaluator) constant(v float64) []vector {
	vecs := make([]vector, ev.steps)
	for k := range vecs {
		vecs[k] = vector{{labels: Labels{}, v: v}}
	}
	return vecs
}

// matrix joins per-step vectors into series sorted by label set.
func (ev *evaluator) matrix(vecs []vector) Result {
	byKey := map[string]*Series{}
	for k, vec := range vecs {
		t := ev.at(k)
		for _, s := range vec {
			series, ok := byKey[s.key]
			if !ok {
				series = &Series{Metric: s.labels}
				byKey[s.key] = series
			}
			series.Samples = append(series.Samples, Sample{T: t, V: s.v})
		}
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]Series, len(keys))
	for i, key := range keys {
		out[i] = *byKey[key]
	}
	return Result{Type: ResultMatrix, Matrix: out}
}

func (ev *evaluator) eval(e logql.SampleExpr) ([]vector, error) {
	if err := ev.ctx.Err(); err != nil {
		return nil, err
	}
	switch e := e.(type) {
	case *logql.RangeAggregationExpr:
		return ev.rangeAgg(e)
	case *logql.VectorAggregationExpr:
		return ev.vectorAgg(e)
	case *logql.BinOpExpr:
		return ev.binOp(e)
	case *logql.VectorExpr:
		return ev.constant(e.Value), nil
	case *logql.LiteralExpr:
		return nil, &QueryError{Msg: "a number is only valid as an operand of a binary operation or as the whole query"}
	}
	return nil, &QueryError{Msg: fmt.Sprintf("unsupported expression %T", e)}
}

// sorted returns samples ordered by key.
func sorted(s []sample) vector {
	sort.Slice(s, func(i, j int) bool { return s[i].key < s[j].key })
	return s
}
