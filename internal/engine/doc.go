// Package engine evaluates grayloki's metric LogQL over per-series bucket
// counts and byte sums supplied by a Source. It is pure: it never fetches
// data and knows nothing of HTTP or Graylog.
//
// Semantics follow Loki 3.7. A range window at evaluation time t is the
// left-open interval (t-range, t], shifted by offset. A series has a sample
// at a step only when its window holds entries. Vector-vector operations
// match series on identical label sets.
package engine
