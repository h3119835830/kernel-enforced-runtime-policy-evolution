"""policy-lint regression bootstrap: expose repo src to the test session."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))
