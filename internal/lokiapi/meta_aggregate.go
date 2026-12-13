package lokiapi

import (
	"errors"
	"slices"
	"time"

	"grayloki/internal/lokiapi/wire"
	"grayloki/internal/translate"
)

type metadataTotal struct {
	labels       wire.Labels
	stamp        int64
	count, bytes uint64
}

func (req *metadataRequest) streamLabelNames() []string {
	names := []string{"service_name", "host", "level", "detected_level"}
	for _, field := range req.model.LabelFields {
		// a configured field cannot take a name that grayloki uses itself.
		if name := translate.SanitizeLabelName(field); name != "" && !translate.Reserved(name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// aggregateTotals counts the rows of the request per value of names and, when
// step is positive, per [k*step, (k+1)*step) milliseconds. ok is false when
// only the rows can answer.
func (h metadataHandler) aggregateTotals(req *metadataRequest, names []string, step int64) (totals []metadataTotal, ok bool, err error) {
	if len(req.plans) == 0 {
		return nil, true, nil
	}
	if len(req.plans) != 1 || !req.plans[0].Exact || step%1000 != 0 || !req.model.CanGroup(req.plans[0], names) {
		return nil, false, nil
	}
	if req.aggregator == nil {
		agg, ok, err := newAggregator(req.ctx, h.client, req.login, req.model, req.plans[0], req.timeRange(), h.Limits.MaxBuckets)
		if err != nil || !ok {
			return nil, false, err
		}
		req.aggregator = &agg
	}
	groups, ok, err := req.aggregator.groups(req.ctx, req.timeRange(), time.Duration(step)*time.Millisecond, names, "")
	if err != nil || !ok {
		return nil, ok, err
	}
	end := req.end.UnixMilli()
	for _, group := range groups {
		total := metadataTotal{labels: group.labels, stamp: end, count: group.count, bytes: group.bytes}
		if step > 0 {
			ms := group.stamp.UnixMilli()
			total.stamp = metadataStamp(ms, step, end)
		}
		totals = append(totals, total)
	}
	return totals, true, nil
}

// labelSets returns the distinct label sets of names for a set-valued route. ok
// is false when a row sample has to answer instead.
func (h metadataHandler) labelSets(req *metadataRequest, names ...string) ([]wire.Labels, bool, error) {
	if req.aggregator == nil && len(req.plans) == 1 {
		// the copies of a message have the same labels.
		agg := wholeAggregator(h.client, req.login, req.model, req.plans[0], h.Limits.MaxBuckets)
		req.aggregator = &agg
	}
	totals, ok, err := h.aggregateTotals(req, names, 0)
	if limit := (*translate.LimitError)(nil); errors.As(err, &limit) {
		return nil, false, nil
	}
	if err != nil || !ok {
		return nil, false, err
	}
	seen := make(map[string]bool, len(totals))
	var sets []wire.Labels
	for _, total := range totals {
		if key := metadataLabelKey(total.labels); !seen[key] {
			seen[key] = true
			sets = append(sets, total.labels)
		}
	}
	return sets, true, nil
}
