//go:build !linux

package main

import "github.com/gorilla/websocket"

func limitUnsent(*websocket.Conn, int) {}
