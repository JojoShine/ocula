//go:build !linux

package guard

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
)

func Start(context.Context, string, string, string, *log.Logger, *http.Client) {}
func ServeFirewall(io.Reader, io.Writer) error                                 { return errors.New("IP guard requires Linux") }
