package main

import (
	"fmt"
	"os"

	"github.com/0xyz-exe/govault/internal/cli"
)

func main() {
	if err := cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "govault:", err)
		os.Exit(1)
	}
}
