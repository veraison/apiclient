// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package common

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestPollingSettings(t *testing.T) {
	client := NewClient(nil)
	period, attempts := client.PollingSettings()
	assert.Equal(t, PollPeriod, period)
	assert.Equal(t, MaxAttempts, attempts)

	client.PollPeriod = 25 * time.Millisecond
	client.MaxAttempts = 1
	period, attempts = client.PollingSettings()
	assert.Equal(t, 25*time.Millisecond, period)
	assert.Equal(t, 1, attempts)

	client.PollPeriod = -time.Second
	client.MaxAttempts = -1
	period, attempts = client.PollingSettings()
	assert.Equal(t, PollPeriod, period)
	assert.Equal(t, MaxAttempts, attempts)
}
