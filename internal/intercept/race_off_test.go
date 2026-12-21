//go:build !race

package intercept

// timeScale stretches timing budgets under the race detector.
const timeScale = 1
