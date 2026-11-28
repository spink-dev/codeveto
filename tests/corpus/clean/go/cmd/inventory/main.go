// Command inventory prints the stock levels of a warehouse file.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
)

type item struct {
	SKU   string `json:"sku"`
	Count int    `json:"count"`
}

func main() {
	path := flag.String("file", "stock.json", "stock file")
	flag.Parse()

	data, err := os.ReadFile(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "inventory:", err)
		os.Exit(1)
	}
	var items []item
	if err := json.Unmarshal(data, &items); err != nil {
		panic(fmt.Errorf("decode %s: %w", *path, err))
	}
	for _, it := range items {
		fmt.Printf("%-12s %6d\n", it.SKU, it.Count)
	}
	fmt.Println("total items:", len(items))
}
