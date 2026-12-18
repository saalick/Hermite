package config

import "testing"

func BenchmarkRedactCleanURL(b *testing.B) {
	dsn := "postgres://hermite:secretpass@127.0.0.1:5432/hermite?sslmode=disable"
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if got := Redact(dsn); got == "" {
			b.Fatal("empty")
		}
	}
}

func BenchmarkRedactTokenQuery(b *testing.B) {
	dsn := "postgres://hermite:secretpass@127.0.0.1:5432/hermite?sslmode=disable&token=abc123&api_key=xyz"
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if got := Redact(dsn); got == "" {
			b.Fatal("empty")
		}
	}
}

func BenchmarkRedactLibpq(b *testing.B) {
	dsn := "host=127.0.0.1 port=5432 user=hermite password=secretpass dbname=hermite sslmode=disable"
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if got := Redact(dsn); got == "" {
			b.Fatal("empty")
		}
	}
}
