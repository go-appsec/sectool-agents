.PHONY: build clean test lint \
	secagent-build secagent-clean secagent-test secagent-lint \
	seclab-build seclab-clean seclab-test seclab-lint

build: secagent-build seclab-build

clean: secagent-clean seclab-clean
	rm -rf bin/

test: secagent-test seclab-test
	cd claude-controller && python3 -m unittest discover tests

lint: secagent-lint seclab-lint

secagent-build:
	$(MAKE) -C secagent build
	@mkdir -p bin
	cp secagent/bin/secagent bin/secagent

secagent-clean:
	$(MAKE) -C secagent clean

secagent-test:
	$(MAKE) -C secagent test

secagent-lint:
	$(MAKE) -C secagent lint

seclab-build:
	$(MAKE) -C seclab build
	@mkdir -p bin
	cp seclab/bin/seclab bin/seclab

seclab-clean:
	$(MAKE) -C seclab clean

seclab-test:
	$(MAKE) -C seclab test

seclab-lint:
	$(MAKE) -C seclab lint
