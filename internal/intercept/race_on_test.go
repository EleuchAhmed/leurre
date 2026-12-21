//go:build race

package intercept

// timeScale stretches timing budgets under the race detector, which slows
// regexp and hashing code by an order of magnitude.
const timeScale = 10
