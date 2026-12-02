#!/bin/sh
set -eu

python3 -u /opt/waf-handler/deploy_rule.py --waf-handler &
echo "WAF rule handler started, PID=$!"
