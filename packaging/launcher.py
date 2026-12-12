"""Script que o PyInstaller transforma no executável CSPM-AWS."""
import sys

from cspm_aws.desktop import main

sys.exit(main())
