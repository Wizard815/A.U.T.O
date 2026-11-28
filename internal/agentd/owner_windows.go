package agentd

import "os"

func owner(os.FileInfo) (int, bool) { return 0, false }
