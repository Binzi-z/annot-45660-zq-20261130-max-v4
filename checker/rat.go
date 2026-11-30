// Package checker implements a finite, declarative safety checker for the
// "stop-state layering" task. It deliberately interprets *only* the vocabulary
// declared inside this repository (see fixture.json and task/PROMPT.txt):
//
//   - finite conditions ........ the declared set of return codes / classes
//   - hierarchical return codes  a code's class is resolved per layer
//   - soft-only fallback points  recheck points may be taken only after a
//     soft failure, never after a hard rejection
//   - rational comparison limit  the guard line is an exact rational, never a
//     float, so boundary comparisons are exact
//
// Anything outside that vocabulary is reported as undeclared and is *not*
// silently given a meaning.
package checker

import (
	"fmt"
	"math/big"
)

// Rational is an exact rational number. It wraps math/big.Rat so that guard
// comparisons (the "rational comparison threshold") are exact: no float
// rounding, no overflow, and boundary equality is decided precisely.
type Rational struct {
	r *big.Rat
}

// NewRational returns num/den. den must be non-zero.
func NewRational(num, den int64) (Rational, error) {
	if den == 0 {
		return Rational{}, fmt.Errorf("rational denominator must be non-zero")
	}
	return Rational{r: big.NewRat(num, den)}, nil
}

// MustRational is NewRational for compile-time constant inputs.
func MustRational(num, den int64) Rational {
	r, err := NewRational(num, den)
	if err != nil {
		panic(err)
	}
	return r
}

// RatFromBig copies a big.Rat so callers cannot mutate internal state.
func RatFromBig(v *big.Rat) Rational {
	return Rational{r: new(big.Rat).Set(v)}
}

// Big returns a copy of the underlying rational.
func (x Rational) Big() *big.Rat { return new(big.Rat).Set(x.r) }

// IsZero reports whether x == 0.
func (x Rational) IsZero() bool { return x.r.Sign() == 0 }

// Cmp compares x to y and returns -1, 0, or +1.
func (x Rational) Cmp(y Rational) int { return x.r.Cmp(y.r) }

// String renders the exact rational (e.g. "2/3", "0", "-5/2").
func (x Rational) String() string { return x.r.RatString() }

// Add returns x+y (used to build boundary probes).
func (x Rational) Add(y Rational) Rational {
	return Rational{r: new(big.Rat).Add(x.r, y.r)}
}

// Sub returns x-y.
func (x Rational) Sub(y Rational) Rational {
	return Rational{r: new(big.Rat).Sub(x.r, y.r)}
}

// Neg returns -x.
func (x Rational) Neg() Rational { return Rational{r: new(big.Rat).Neg(x.r)} }

// Scale returns x * k for integer k.
func (x Rational) Scale(k int64) Rational {
	return Rational{r: new(big.Rat).Mul(x.r, big.NewRat(k, 1))}
}

// Neighbors returns two exact rationals immediately below and above x.
// The spacing is 1/step. It is used to construct boundary probes that are
// guaranteed to straddle x without relying on floating point.
func (x Rational) Neighbors(step int64) (below, above Rational) {
	if step <= 0 {
		panic("step must be positive")
	}
	d := MustRational(1, step)
	return x.Sub(d), x.Add(d)
}

// Guard models the警戒线 ("guard line"): a read is permitted only while the
// measured rational stays inside the line. "Inside" is value <= limit when
// Inclusive is true, and value < limit otherwise. Both variants are supported
// so the boundary can be tested under either reading; the tool never guesses.
type Guard struct {
	Limit     Rational
	Inclusive bool
}

// Inside reports whether v satisfies the guard line.
func (g Guard) Inside(v Rational) bool {
	c := v.Cmp(g.Limit)
	if g.Inclusive {
		return c <= 0
	}
	return c < 0
}

// String renders the guard in a certificate-friendly form.
func (g Guard) String() string {
	op := "<"
	if g.Inclusive {
		op = "<="
	}
	return fmt.Sprintf("value %s %s", op, g.Limit)
}
