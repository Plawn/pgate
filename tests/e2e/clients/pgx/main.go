// pgx v5 (its own protocol implementation, in Go). Connection: the PG*
// environment, which pgx reads like libpq does.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	prefix = os.Getenv("E2E_PREFIX")
	rows   = 200000
	pad    = strings.Repeat("0", 64)
)

type lineCounter struct{ lines int }

func (c *lineCounter) Write(p []byte) (int, error) {
	c.lines += bytes.Count(p, []byte{'\n'})
	return len(p), nil
}

func connect(ctx context.Context) (*pgx.Conn, error) {
	return pgx.Connect(ctx, "")
}

func simple(ctx context.Context) (string, error) {
	conn, err := connect(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close(ctx)
	var n int
	if err := conn.QueryRow(ctx, "select 1+1", pgx.QueryExecModeSimpleProtocol).Scan(&n); err != nil {
		return "", err
	}
	if n != 2 {
		return "", fmt.Errorf("got %d", n)
	}
	return "", nil
}

func prepared(ctx context.Context) (string, error) {
	conn, err := connect(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close(ctx)
	if _, err := conn.Prepare(ctx, "e2e_add", "select $1::int + $2::int"); err != nil {
		return "", err
	}
	for a := 0; a < 3; a++ {
		var n int
		if err := conn.QueryRow(ctx, "e2e_add", a, 40).Scan(&n); err != nil {
			return "", err
		}
		if n != a+40 {
			return "", fmt.Errorf("got %d", n)
		}
	}
	// The default mode: statements prepared and cached behind the scenes.
	var n int
	if err := conn.QueryRow(ctx, "select $1::int * 2", 21).Scan(&n); err != nil || n != 42 {
		return "", fmt.Errorf("got %d: %v", n, err)
	}
	return "", nil
}

func transaction(ctx context.Context) (string, error) {
	conn, err := connect(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close(ctx)
	table := prefix + "_tx"
	if _, err := conn.Exec(ctx, "drop table if exists "+table); err != nil {
		return "", err
	}
	if _, err := conn.Exec(ctx, "create table "+table+" (id int primary key, v text)"); err != nil {
		return "", err
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, "insert into "+table+" values (1, 'lost')"); err != nil {
		return "", err
	}
	if err := tx.Rollback(ctx); err != nil {
		return "", err
	}
	tx, err = conn.Begin(ctx)
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, "insert into "+table+" values ($1, $2)", 2, "kept"); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	var kept string
	if err := conn.QueryRow(ctx, "select string_agg(v, ',') from "+table).Scan(&kept); err != nil {
		return "", err
	}
	if kept != "kept" {
		return "", fmt.Errorf("got %q", kept)
	}
	return "", nil
}

func copyBothWays(ctx context.Context) (string, error) {
	conn, err := connect(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close(ctx)
	table := prefix + "_copy"
	if _, err := conn.Exec(ctx, "drop table if exists "+table); err != nil {
		return "", err
	}
	if _, err := conn.Exec(ctx, "create table "+table+" (id int, payload text)"); err != nil {
		return "", err
	}
	source := pgx.CopyFromSlice(rows, func(i int) ([]any, error) { return []any{int32(i), pad}, nil })
	sent, err := conn.CopyFrom(ctx, pgx.Identifier{table}, []string{"id", "payload"}, source)
	if err != nil {
		return "", err
	}
	if int(sent) != rows {
		return "", fmt.Errorf("%d rows sent", sent)
	}
	counter := &lineCounter{}
	if _, err := conn.PgConn().CopyTo(ctx, counter, "copy "+table+" to stdout"); err != nil {
		return "", err
	}
	if counter.lines != rows {
		return "", fmt.Errorf("%d rows back", counter.lines)
	}
	return fmt.Sprintf("%d rows each way (binary in, text out)", rows), nil
}

func notify(ctx context.Context) (string, error) {
	listener, err := connect(ctx)
	if err != nil {
		return "", err
	}
	defer listener.Close(ctx)
	sender, err := connect(ctx)
	if err != nil {
		return "", err
	}
	defer sender.Close(ctx)
	channel := prefix + "_ch"
	if _, err := listener.Exec(ctx, "listen "+channel); err != nil {
		return "", err
	}
	if _, err := sender.Exec(ctx, "select pg_notify($1, 'hello')", channel); err != nil {
		return "", err
	}
	waiting, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	got, err := listener.WaitForNotification(waiting)
	if err != nil {
		return "", err
	}
	if got.Payload != "hello" {
		return "", fmt.Errorf("got %q", got.Payload)
	}
	return "", nil
}

func cancel(ctx context.Context) (string, error) {
	conn, err := connect(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close(ctx)
	failed := make(chan error, 1)
	go func() {
		time.Sleep(time.Second)
		failed <- conn.PgConn().CancelRequest(ctx)
	}()
	started := time.Now()
	_, err = conn.Exec(ctx, "select pg_sleep(30)")
	if sending := <-failed; sending != nil {
		return "", fmt.Errorf("cancel request: %w", sending)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "57014" {
		return "", fmt.Errorf("not cancelled: %v", err)
	}
	if time.Since(started) > 15*time.Second {
		return "", errors.New("cancelled too late")
	}
	return "", nil
}

func main() {
	if n, err := strconv.Atoi(os.Getenv("E2E_COPY_ROWS")); err == nil {
		rows = n
	}
	scenarios := []struct {
		name string
		run  func(context.Context) (string, error)
	}{
		{"simple", simple}, {"prepared", prepared}, {"transaction", transaction},
		{"copy", copyBothWays}, {"notify", notify}, {"cancel", cancel},
	}
	for _, scenario := range scenarios {
		ctx, stop := context.WithTimeout(context.Background(), 2*time.Minute)
		detail, err := scenario.run(ctx)
		stop()
		status := "ok"
		if err != nil {
			status, detail = "fail", err.Error()
		}
		fmt.Printf("RESULT %s %s %s\n", scenario.name, status, strings.Join(strings.Fields(detail), " "))
	}
}
