package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/taha2samy-3/doks-firewall-guard/internal/guard"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := guard.LoadConfig()
	if err != nil {
		logger.Error("invalid configuration", slog.String("error", err.Error()))
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	runner := guard.NewRunner(cfg, logger)
	if cfg.Once {
		if err := runner.Run(ctx); err != nil {
			logger.Error("firewall guard run failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
		return
	}

	srv := guard.NewServer(runner, cfg, logger)
	if err := srv.Start(ctx); err != nil {
		logger.Error("firewall guard server failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}
