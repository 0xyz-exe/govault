package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/0xyz-exe/govault/internal/vault"
	"golang.org/x/term"
)

func Run(args []string, in io.Reader, out, errOut io.Writer) error {
	if len(args) == 0 {
		help(out)
		return nil
	}
	switch args[0] {
	case "--help", "-h", "help":
		help(out)
		return nil
	case "version":
		fmt.Fprintln(out, "govault dev")
		return nil
	case "init", "add", "list", "extract", "verify", "info", "remove":
	default:
		return fmt.Errorf("unknown command %q (try govault --help)", args[0])
	}
	cmd := args[0]
	if len(args) > 1 && (args[1] == "--help" || args[1] == "-h") {
		commandHelp(out, cmd)
		return nil
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(errOut)
	reader := bufio.NewReader(in)
	terminal, _ := in.(*os.File)
	vaultPath := fs.String("vault", "./my-vault", "vault directory")
	output := fs.String("output", "", "output file or directory")
	jsonOut := fs.Bool("json", false, "write JSON output")
	dryRun := fs.Bool("dry-run", false, "show removal target without changing the vault")
	noColor := fs.Bool("no-color", false, "disable color output")
	if err := fs.Parse(flagsFirst(args[1:])); err != nil {
		return err
	}
	_ = noColor
	v, err := vault.Open(*vaultPath)
	if err != nil {
		return err
	}
	switch cmd {
	case "init":
		p, err := password(reader, terminal, out)
		if err != nil {
			return err
		}
		q, err := password(reader, terminal, out)
		if err != nil {
			return err
		}
		if p != q {
			return errors.New("passphrases do not match")
		}
		if err := v.Init(p); err != nil {
			return err
		}
		fmt.Fprintln(out, "Vault initialized. Forgotten passphrases cannot be recovered.")
		return nil
	case "add":
		if fs.NArg() != 1 {
			return errors.New("usage: govault add FILE --vault PATH")
		}
		p, err := password(reader, terminal, out)
		if err != nil {
			return err
		}
		e, err := v.Add(fs.Arg(0), p)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Encrypted %s (ID %s, %d bytes).\n", e.Name, e.ID, e.Size)
		return nil
	case "list":
		p, err := password(reader, terminal, out)
		if err != nil {
			return err
		}
		entries, err := v.List(p)
		if err != nil {
			return err
		}
		if *jsonOut {
			return json.NewEncoder(out).Encode(entries)
		}
		for _, e := range entries {
			fmt.Fprintf(out, "%s\t%d bytes\t%s\n", e.ID, e.Size, e.Name)
		}
		return nil
	case "extract":
		if fs.NArg() != 1 || *output == "" {
			return errors.New("usage: govault extract ENTRY_ID --output FILE --vault PATH")
		}
		p, err := password(reader, terminal, out)
		if err != nil {
			return err
		}
		if err := v.Extract(fs.Arg(0), *output, p); err != nil {
			return err
		}
		fmt.Fprintf(out, "Extracted to %s.\n", *output)
		return nil
	case "verify":
		p, err := password(reader, terminal, out)
		if err != nil {
			return err
		}
		if err := v.Verify(p); err != nil {
			return err
		}
		fmt.Fprintln(out, "Vault integrity verified.")
		return nil
	case "info":
		p, err := password(reader, terminal, out)
		if err != nil {
			return err
		}
		m, count, bytes, err := v.Info(p)
		if err != nil {
			return err
		}
		if *jsonOut {
			return json.NewEncoder(out).Encode(map[string]any{"format_version": m.FormatVersion, "backend": m.Backend, "entries": count, "storage_bytes": bytes, "application_version": "dev"})
		}
		fmt.Fprintf(out, "Format: %d\nBackend: %s\nEntries: %d\nStorage: %d bytes\n", m.FormatVersion, m.Backend, count, bytes)
		return nil
	case "remove":
		if fs.NArg() != 1 {
			return errors.New("usage: govault remove ENTRY_ID --vault PATH [--dry-run]")
		}
		p, err := password(reader, terminal, out)
		if err != nil {
			return err
		}
		if *dryRun {
			entry, err := v.PlanRemove(fs.Arg(0), p)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "Dry run: would remove %s (ID %s, %d bytes). Vault unchanged.\n", entry.Name, entry.ID, entry.Size)
			return nil
		}
		fmt.Fprintf(out, "Remove entry %s? [y/N] ", fs.Arg(0))
		answer, _ := reader.ReadString('\n')
		if strings.TrimSpace(strings.ToLower(answer)) != "y" {
			return errors.New("removal cancelled")
		}
		if err := v.Remove(fs.Arg(0), p); err != nil {
			return err
		}
		fmt.Fprintln(out, "Entry removed; physical erasure is not guaranteed.")
		return nil
	}
	return nil
}

func flagsFirst(args []string) []string {
	flags := make([]string, 0, len(args))
	positional := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if a == "--vault" || a == "--output" {
				if strings.Contains(a, "=") {
					continue
				}
				if i+1 >= len(args) {
					continue
				}
				i++
				flags = append(flags, args[i])
			}
		} else {
			positional = append(positional, a)
		}
	}
	return append(flags, positional...)
}

func password(reader *bufio.Reader, f *os.File, out io.Writer) (string, error) {
	if f != nil && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(out, "Passphrase: ")
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(out)
		return string(b), err
	}
	fmt.Fprint(out, "Passphrase: ")
	b, err := reader.ReadString('\n')
	return strings.TrimRight(b, "\r\n"), err
}
func help(w io.Writer) {
	fmt.Fprintln(w, "GoVault — Your files. Your keys. Your vault.\n\nCommands: init, add, list, extract, verify, info, remove, version\nUse: govault COMMAND --help\nPassphrases are entered interactively; never pass them as command-line arguments.")
}

func commandHelp(w io.Writer, command string) {
	usage := map[string]string{
		"init":    "govault init --vault PATH",
		"add":     "govault add FILE --vault PATH",
		"list":    "govault list --vault PATH [--json]",
		"extract": "govault extract ENTRY_ID --output FILE --vault PATH",
		"verify":  "govault verify --vault PATH",
		"info":    "govault info --vault PATH [--json]",
		"remove":  "govault remove ENTRY_ID --vault PATH [--dry-run]",
	}
	fmt.Fprintf(w, "%s\n", usage[command])
}
