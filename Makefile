.PHONY: up down test lint fmt seed simulate loadtest

up:            ## start the full dev stack
	docker compose up -d --build

down:
	docker compose down

test:          ## run all unit/API tests
	cd backend && uv run pytest -q
	cd sensors && uv run pytest -q
	cd frontend && npm test

lint:
	cd backend && uv run ruff check . && uv run ruff format --check . && uv run mypy app
	cd sensors && uv run ruff check . && uv run ruff format --check . && uv run mypy honeynest_sensor
	cd frontend && npm run lint && npm run typecheck

fmt:
	cd backend && uv run ruff format . && uv run ruff check --fix .
	cd sensors && uv run ruff format . && uv run ruff check --fix .
	cd frontend && npm run format

seed:          ## create demo org/users/sensors + sample events
	cd backend && uv run python -m scripts.seed

simulate:      ## fire fake attacks at the local sensors
	cd sensors && uv run python ../scripts/simulate_attacks.py

loadtest:      ## k6 against the local stack (see loadtest/RESULTS.md)
	docker run --rm -i --network honeynest_default -e API=http://api:8000 	  -v "$(CURDIR)/loadtest:/scripts" grafana/k6:0.57.0 run /scripts/k6_ingest.js
