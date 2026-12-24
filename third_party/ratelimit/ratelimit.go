// Copyright 2026 The Outline Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package ratelimit stands in for the module of the same name, whose licence (LGPL) does not fit an app that
// links everything into one library. It was written new, from the three names that github.com/xtls/reality uses
// for the fallback traffic of a REALITY server. We ship only a client, which never gets here, so nothing is
// slowed down. Do not run a server with it.
package ratelimit

// Bucket limits nothing.
type Bucket struct{}

// NewBucketWithRate returns a Bucket. Both limits are ignored.
func NewBucketWithRate(rate float64, capacity int64) *Bucket { return &Bucket{} }

// Wait returns at once.
func (*Bucket) Wait(count int64) {}
