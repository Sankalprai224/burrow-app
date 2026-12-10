//go:build !linux

package main

import (
	"errors"
	"log"
)

type routeSwitcher struct{}

func newRouteSwitcher(links []string) (*routeSwitcher, error) {
	log.Printf("link failover (BURROW_LINKS) is not supported on this OS")
	return nil, errors.New("not supported on this OS")
}

func (r *routeSwitcher) prefer(string) error { return nil }
func (r *routeSwitcher) restore()            {}
