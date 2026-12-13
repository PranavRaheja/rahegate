.PHONY: benchmark cloudtrail-replay dashboard demo test report eval-injection tf-check tf-test clean

demo:
	PYTHONPATH=src python -m rahegate demo --out artifacts/demo

dashboard: demo
	@echo "Open artifacts/demo/dashboard.html in your browser."

test:
	PYTHONPATH=src python -m pytest -q

report:
	PYTHONPATH=src python -m rahegate report --db artifacts/demo/rahegate.db --output artifacts/demo/report.html

eval-injection:
	PYTHONPATH=src python -m rahegate eval-injection --out artifacts/injection-eval

tf-check:
	terraform fmt -check -recursive deploy/terraform
	cd deploy/terraform/envs/lab && terraform init -backend=false -input=false >/dev/null && terraform validate

tf-test:
	cd deploy/terraform/modules/security_pipeline && terraform init -backend=false -input=false >/dev/null && terraform test

clean:
	rm -rf artifacts .pytest_cache deploy/terraform/modules/security_pipeline/.build

benchmark:
	PYTHONPATH=src python -m rahegate benchmark --runs 30 --out artifacts/benchmark.json

cloudtrail-replay:
	PYTHONPATH=src python -m rahegate benchmark-cloudtrail --copies 100
