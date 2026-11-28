//go:build !linux && !windows

package probe

import "context"

func dmi() (string, string) { return "", "" }

func failedServices(ctx context.Context, watch []string) ([]string, error) { return nil, nil }
