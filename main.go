package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

func usage() {
	fmt.Fprintf(os.Stderr, `usage:
  potclient mint [-in file] [-out file]
  potclient complete -body file -identifier string -day int [-out file]

mint reads inputData (stdin if -in is omitted) and writes a PoTokenResultWrap
protobuf. complete reads a JSON request body, computes the PoW salt for the
identifier and day, and writes the body with ,"salt":N inserted before the
closing brace. Write to stdout if -out is omitted.
`)
}

func readInput(path string) ([]byte, error) {
	if path == "" {
		data, err := io.ReadAll(os.Stdin)
		if data == nil {
			data = []byte{}
		}
		return data, err
	}
	data, err := os.ReadFile(path)
	if data == nil {
		data = []byte{}
	}
	return data, err
}

func writeOutput(path string, data []byte) error {
	if path == "" {
		_, err := os.Stdout.Write(data)
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "mint":
		fs := flag.NewFlagSet("mint", flag.ExitOnError)
		in := fs.String("in", "", "input file (default stdin)")
		out := fs.String("out", "", "output file (default stdout)")
		fs.Parse(os.Args[2:])
		input, err := readInput(*in)
		if err != nil {
			fmt.Fprintln(os.Stderr, "read input:", err)
			os.Exit(1)
		}
		token, err := MintPoToken(input)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mint:", err)
			os.Exit(1)
		}
		if err := writeOutput(*out, token); err != nil {
			fmt.Fprintln(os.Stderr, "write output:", err)
			os.Exit(1)
		}
	case "complete":
		fs := flag.NewFlagSet("complete", flag.ExitOnError)
		bodyPath := fs.String("body", "-", "body JSON file, or - for stdin")
		identifier := fs.String("identifier", "", "identifier string")
		day := fs.Int64("day", 0, "day number (int32)")
		out := fs.String("out", "", "output file (default stdout)")
		fs.Parse(os.Args[2:])
		body, err := readInput(*bodyPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "read body:", err)
			os.Exit(1)
		}
		idBytes := []byte(*identifier)
		result, err := CompleteRequest(body, idBytes, int32(*day))
		if err != nil {
			fmt.Fprintln(os.Stderr, "complete:", err)
			os.Exit(1)
		}
		if err := writeOutput(*out, result); err != nil {
			fmt.Fprintln(os.Stderr, "write output:", err)
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(2)
	}
}
