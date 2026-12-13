package engine

import (
	"container/heap"
	"fmt"
	"math"

	"grayloki/internal/logql"
)

func (ev *evaluator) vectorAgg(e *logql.VectorAggregationExpr) ([]vector, error) {
	switch e.Op {
	case logql.VectorSum, logql.VectorCount, logql.VectorAvg, logql.VectorMin, logql.VectorMax,
		logql.VectorTopK, logql.VectorBottomK:
	default:
		return nil, &QueryError{Msg: fmt.Sprintf("vector aggregation %s is not supported", e.Op)}
	}
	in, err := ev.eval(e.Left)
	if err != nil {
		return nil, err
	}
	out := make([]vector, len(in))
	for k, vec := range in {
		if k&255 == 0 {
			if err := ev.ctx.Err(); err != nil {
				return nil, err
			}
		}
		if e.Op == logql.VectorTopK || e.Op == logql.VectorBottomK {
			out[k] = selectK(e, vec)
		} else {
			out[k] = aggregate(e, vec)
		}
	}
	return out, nil
}

type group struct {
	labels Labels
	value  float64
	mean   float64
	count  int
}

// groupLabels returns the labels a sample is grouped under.
func groupLabels(g *logql.Grouping, l Labels) Labels {
	out := Labels{}
	if g == nil {
		return out
	}
	if g.Without {
		for n, v := range l {
			out[n] = v
		}
		for _, n := range g.Labels {
			delete(out, n)
		}
		delete(out, metricName)
		return out
	}
	for _, n := range g.Labels {
		if v, ok := l[n]; ok {
			out[n] = v
		}
	}
	return out
}

// aggregate folds sum, count, avg, min and max. The arithmetic follows Loki:
// avg is a running mean, and min and max replace a NaN accumulator.
func aggregate(e *logql.VectorAggregationExpr, vec vector) vector {
	groups := map[string]*group{}
	for _, s := range vec {
		gl := groupLabels(e.Grouping, s.labels)
		key := gl.key()
		g, ok := groups[key]
		if !ok {
			groups[key] = &group{labels: gl, value: s.v, mean: s.v, count: 1}
			continue
		}
		switch e.Op {
		case logql.VectorSum:
			g.value += s.v
		case logql.VectorAvg:
			g.count++
			g.mean += (s.v - g.mean) / float64(g.count)
		case logql.VectorMax:
			if g.value < s.v || math.IsNaN(g.value) {
				g.value = s.v
			}
		case logql.VectorMin:
			if g.value > s.v || math.IsNaN(g.value) {
				g.value = s.v
			}
		case logql.VectorCount:
			g.count++
		}
	}
	out := make(vector, 0, len(groups))
	for key, g := range groups {
		v := g.value
		switch e.Op {
		case logql.VectorAvg:
			v = g.mean
		case logql.VectorCount:
			v = float64(g.count)
		}
		out = append(out, sample{labels: g.labels, key: key, v: v})
	}
	return sorted(out)
}

// kHeap keeps the weakest kept sample at the root, as Prometheus does, so
// that ties between equal values resolve the same way: the sample seen first
// stays.
type kHeap struct {
	items   []sample
	topMode bool
}

func (h *kHeap) Len() int           { return len(h.items) }
func (h *kHeap) Less(i, j int) bool { return h.weaker(h.items[i].v, h.items[j].v) }

// weaker reports whether a would be dropped before b; NaN is always weaker.
func (h *kHeap) weaker(a, b float64) bool {
	if math.IsNaN(a) {
		return true
	}
	if h.topMode {
		return a < b
	}
	return a > b
}
func (h *kHeap) Swap(i, j int) { h.items[i], h.items[j] = h.items[j], h.items[i] }
func (h *kHeap) Push(x any)    { h.items = append(h.items, x.(sample)) }
func (h *kHeap) Pop() any {
	n := len(h.items)
	el := h.items[n-1]
	h.items = h.items[:n-1]
	return el
}

// selectK keeps the k largest (topk) or smallest (bottomk) samples of each
// group with their original labels.
func selectK(e *logql.VectorAggregationExpr, vec vector) vector {
	if e.Param < 1 {
		return nil
	}
	top := e.Op == logql.VectorTopK
	heaps := map[string]*kHeap{}
	for _, s := range vec {
		key := groupLabels(e.Grouping, s.labels).key()
		h, ok := heaps[key]
		if !ok {
			h = &kHeap{topMode: top}
			heaps[key] = h
			heap.Push(h, s)
			continue
		}
		if h.Len() < e.Param || h.weaker(h.items[0].v, s.v) {
			if h.Len() == e.Param {
				heap.Pop(h)
			}
			heap.Push(h, s)
		}
	}
	var out vector
	for _, h := range heaps {
		out = append(out, h.items...)
	}
	return sorted(out)
}
