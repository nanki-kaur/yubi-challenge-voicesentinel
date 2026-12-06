.PHONY: build run test serve benchmark

IMAGE = voicesentinel:1.0

build:
	docker build -t $(IMAGE) .

run: build
	docker run --rm $(IMAGE) python -m pytest tests -q
	docker run --rm $(IMAGE)

test: build
	docker run --rm $(IMAGE) python -m pytest tests -q

serve: build
	docker run --rm -p 127.0.0.1:8000:8000 -v voicesentinel-data-v2:/state -e VOICESENTINEL_DB=/state/audits.sqlite3 $(IMAGE) sh -c 'python -m voicesentinel.batch --input data/sample.jsonl --database /state/audits.sqlite3 && exec uvicorn voicesentinel.api:create_app --factory --host 0.0.0.0 --port 8000'

benchmark: build
	docker run --rm -v "$(CURDIR)/reports:/app/reports" $(IMAGE) python scripts/benchmark.py --count 100000 --storage-count 100000
