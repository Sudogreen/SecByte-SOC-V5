.PHONY: build run test up stop
build:
	cd frontend && npm ci && npm run build
run:
	bash Start.command
test:
	.venv/bin/python -m pip install -r backend/dev.txt
	cd backend && ../.venv/bin/python -m pytest -q
up:
	bash Docker.command
stop:
	bash Docker.command stop
