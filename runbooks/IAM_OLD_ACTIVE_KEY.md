# IAM_OLD_ACTIVE_KEY: aged credentials

Age is a policy signal, not proof of compromise. Review key last-used metadata and workload owner. Rotate in stages: create replacement, update consumers, validate service, disable old key, observe, then delete after an approved retention interval. Never paste secret access keys into an LLM prompt.
