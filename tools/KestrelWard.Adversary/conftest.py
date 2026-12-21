"""Garante que os módulos do Adversary (stdlib-only) sejam importáveis nos testes."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
