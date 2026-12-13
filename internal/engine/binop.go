package engine

import (
	"fmt"
	"math"

	"grayloki/internal/logql"
)

func (ev *evaluator) binOp(e *logql.BinOpExpr) ([]vector, error) {
	switch e.Op {
	case logql.OpAnd, logql.OpOr, logql.OpUnless:
		return ev.setOp(e)
	}
	left, leftNum := e.Left.(*logql.LiteralExpr)
	right, rightNum := e.Right.(*logql.LiteralExpr)
	switch {
	case leftNum && rightNum:
		return nil, &QueryError{Msg: "binary operation between two numbers is not supported; fold it first"}
	case leftNum:
		in, err := ev.eval(e.Right)
		if err != nil {
			return nil, err
		}
		return withLiteral(e, in, left.Value, true), nil
	case rightNum:
		in, err := ev.eval(e.Left)
		if err != nil {
			return nil, err
		}
		return withLiteral(e, in, right.Value, false), nil
	}
	return ev.vectorVector(e)
}

// withLiteral applies the operator between every sample and the number. A
// comparison without bool keeps the vector side's value.
func withLiteral(e *logql.BinOpExpr, in []vector, num float64, litLeft bool) []vector {
	out := make([]vector, len(in))
	for k, vec := range in {
		res := make(vector, 0, len(vec))
		for _, s := range vec {
			l, r := s.v, num
			if litLeft {
				l, r = num, s.v
			}
			v, ok := apply(e.Op, l, r, e.ReturnBool, s.v)
			if ok {
				s.v = v
				res = append(res, s)
			}
		}
		out[k] = res
	}
	return out
}

// vectorVector matches samples on identical label sets and keeps the left
// sample's labels.
func (ev *evaluator) vectorVector(e *logql.BinOpExpr) ([]vector, error) {
	lhs, err := ev.eval(e.Left)
	if err != nil {
		return nil, err
	}
	rhs, err := ev.eval(e.Right)
	if err != nil {
		return nil, err
	}
	out := make([]vector, len(lhs))
	for k := range lhs {
		right := make(map[string]float64, len(rhs[k]))
		for _, s := range rhs[k] {
			right[s.key] = s.v
		}
		res := make(vector, 0, len(lhs[k]))
		for _, s := range lhs[k] {
			rv, ok := right[s.key]
			if !ok {
				continue
			}
			if v, keep := apply(e.Op, s.v, rv, e.ReturnBool, s.v); keep {
				s.v = v
				res = append(res, s)
			}
		}
		out[k] = res
	}
	return out, nil
}

// setOp evaluates and, or and unless on label sets.
func (ev *evaluator) setOp(e *logql.BinOpExpr) ([]vector, error) {
	if _, ok := e.Left.(*logql.LiteralExpr); ok {
		return nil, &QueryError{Msg: fmt.Sprintf("unexpected number for left leg of logical/set binary operation (%s)", e.Op)}
	}
	if _, ok := e.Right.(*logql.LiteralExpr); ok {
		return nil, &QueryError{Msg: fmt.Sprintf("unexpected number for right leg of logical/set binary operation (%s)", e.Op)}
	}
	lhs, err := ev.eval(e.Left)
	if err != nil {
		return nil, err
	}
	rhs, err := ev.eval(e.Right)
	if err != nil {
		return nil, err
	}
	out := make([]vector, len(lhs))
	for k := range lhs {
		inRight := make(map[string]struct{}, len(rhs[k]))
		for _, s := range rhs[k] {
			inRight[s.key] = struct{}{}
		}
		var res vector
		switch e.Op {
		case logql.OpAnd:
			for _, s := range lhs[k] {
				if _, ok := inRight[s.key]; ok {
					res = append(res, s)
				}
			}
		case logql.OpUnless:
			for _, s := range lhs[k] {
				if _, ok := inRight[s.key]; !ok {
					res = append(res, s)
				}
			}
		case logql.OpOr:
			inLeft := make(map[string]struct{}, len(lhs[k]))
			res = append(res, lhs[k]...)
			for _, s := range lhs[k] {
				inLeft[s.key] = struct{}{}
			}
			for _, s := range rhs[k] {
				if _, ok := inLeft[s.key]; !ok {
					res = append(res, s)
				}
			}
			res = sorted(res)
		}
		out[k] = res
	}
	return out, nil
}

// apply computes l op r. For a comparison it reports whether the sample is
// kept: with bool every sample is kept with value 1 or 0, otherwise a false
// comparison drops the sample and a true one keeps keepValue.
func apply(op logql.BinaryOp, l, r float64, returnBool bool, keepValue float64) (float64, bool) {
	var cmp bool
	switch op {
	case logql.OpAdd:
		return l + r, true
	case logql.OpSub:
		return l - r, true
	case logql.OpMul:
		return l * r, true
	case logql.OpDiv:
		if r == 0 {
			return math.NaN(), true
		}
		return l / r, true
	case logql.OpMod:
		if r == 0 {
			return math.NaN(), true
		}
		return math.Mod(l, r), true
	case logql.OpPow:
		return math.Pow(l, r), true
	case logql.OpEq:
		cmp = l == r
	case logql.OpNeq:
		cmp = l != r
	case logql.OpGt:
		cmp = l > r
	case logql.OpGte:
		cmp = l >= r
	case logql.OpLt:
		cmp = l < r
	case logql.OpLte:
		cmp = l <= r
	default:
		return math.NaN(), false
	}
	if returnBool {
		if cmp {
			return 1, true
		}
		return 0, true
	}
	return keepValue, cmp
}
