PYTHON ?= python

.PHONY: install lint test eval demo up down

install:
	$(PYTHON) tasks.py install

lint:
	$(PYTHON) tasks.py lint

test:
	$(PYTHON) tasks.py test

eval:
	$(PYTHON) tasks.py eval

demo:
	$(PYTHON) tasks.py demo

up:
	$(PYTHON) tasks.py up

down:
	$(PYTHON) tasks.py down
