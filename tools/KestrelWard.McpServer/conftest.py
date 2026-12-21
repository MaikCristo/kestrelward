"""Garante que os módulos do MCP Server sejam importáveis nos testes."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
