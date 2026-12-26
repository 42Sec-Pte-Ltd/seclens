// Package dnsask carries how a DNS question is to be asked, from a check to the
// resolver. It is a leaf package, so every RFC package can import it.
package dnsask

import "context"

type secondOpinionKey struct{}

// WithSecondOpinion marks ctx: ask the providers that have not answered this
// question yet too. A check uses it where one provider's "nothing there" or
// missing AD bit would change its result. A resolver with a single server
// ignores it.
func WithSecondOpinion(ctx context.Context) context.Context {
	return context.WithValue(ctx, secondOpinionKey{}, true)
}

// SecondOpinion reports whether ctx was marked by WithSecondOpinion.
func SecondOpinion(ctx context.Context) bool {
	v, _ := ctx.Value(secondOpinionKey{}).(bool)
	return v
}
