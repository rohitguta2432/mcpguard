"""Allow `python -m mcpguard.scan` invocation."""
from .scan import main
import sys
sys.exit(main())
