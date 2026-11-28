//go:build !linux

package probe

import (
	"context"

	"github.com/wizard815/auto/internal/report"
)

func distro(context.Context) *report.Linux { return nil }
