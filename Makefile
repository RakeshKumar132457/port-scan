.PHONY: test check clean

test:
	python3 -m unittest discover -s tests -p "test_*.py" -v

check:
	python3 -m compileall -q port_scanner tests
	$(MAKE) test

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} +
	rm -rf build dist *.egg-info
