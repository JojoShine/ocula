//go:build !linux

package guard

import (
	"context"
	"errors"
	"io"
	"log"
)

func Start(context.Context, string, string, string, *log.Logger) {}
func ServeFirewall(io.Reader, io.Writer) error                   { return errors.New("IP guard requires Linux") }
