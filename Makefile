PREFIX ?= $(HOME)/.local

.PHONY: install check init

check:
	/usr/bin/python3 -I -c 'import runpy; m=runpy.run_path("julis-vpn"); compile(m["WATCH"], "watcher", "exec")'
	./julis-vpn --help >/dev/null
	/usr/bin/python3 -I test_vpn.py

install: check
	mkdir -p "$(PREFIX)/bin"
	install -m 755 julis-vpn "$(PREFIX)/bin/julis-vpn.new"
	mv -f "$(PREFIX)/bin/julis-vpn.new" "$(PREFIX)/bin/julis-vpn"

init:
	@set -eu; umask 077; \
	dir="$(HOME)/.config/julis-vpn"; \
	mkdir -p "$$dir"; \
	for name in settings xray; do \
		dest="$$dir/$$name.json"; \
		if [ -f "$$dest" ]; then \
			echo "Сохранён существующий $$name.json"; \
		elif [ -e "$$dest" ] || [ -L "$$dest" ]; then \
			echo "Проверьте путь $$dest" >&2; exit 1; \
		else \
			(set -C; cat "examples/$$name.example.json" > "$$dest"); \
			echo "Создан $$name.json"; \
		fi; \
	done
	@echo "Настройте ~/.config/julis-vpn/settings.json и ~/.config/julis-vpn/xray.json по README."
