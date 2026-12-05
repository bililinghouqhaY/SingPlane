package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"singplane/server/internal/config"
	"singplane/server/internal/db"
	"singplane/server/internal/handler"
	"singplane/server/internal/service"
	"singplane/server/internal/version"
)

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--version" || os.Args[1] == "-version") {
		fmt.Println(version.String())
		return
	}
	c := config.Load()
	database, err := db.Open(c.Database, os.Stdout)
	if err != nil {
		log.Fatal(err)
	}
	defer database.Close()
	if err := service.MigrateAnyTLSSchema(context.Background(), database); err != nil {
		log.Fatal(err)
	}
	router, err := handler.New(database, c)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go service.Schedule(ctx, database)
	uptimeDone := make(chan struct{})
	go func() {
		defer close(uptimeDone)
		service.CollectUptime(ctx, database)
	}()
	server := http.Server{Addr: c.Listen, Handler: router, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 64 << 10}
	done := make(chan struct{})
	go func() {
		<-ctx.Done()
		deadline, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		server.Shutdown(deadline)
		close(done)
	}()
	log.Printf("SingPlane %s listening on %s", version.Label(), c.Listen)
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	<-done
	<-uptimeDone
}
