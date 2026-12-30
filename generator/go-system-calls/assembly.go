package main

import (
	"os"
	"regexp"
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
)

// An assemblyBlock holds what one TEXT block of an assembly file names. function is the block's Go declaration,
// which is nil for a block that Go declares nowhere and for a file's lines before its first block.
type assemblyBlock struct {
	packagePath string
	function    *ssa.Function
	named       []*ssa.Function
	systemCalls []string
}

// assemblySymbol matches a symbol as package·name<>(SB). Its groups are the package path, the name, and the <> of a file's own symbol.
var assemblySymbol = regexp.MustCompile(`([\pL\pN_∕.]*)·([\pL\pN_]+)(<\w*>)?\(SB\)`)

var assemblySystemCall = regexp.MustCompile(`SYS_\w+`)

// assemblyBlocks reads the assembly of the loaded packages: the functions that each block names, which it can
// call, and the names of the system call numbers that it loads.
func assemblyBlocks(program *ssa.Program, loaded []*packages.Package) []*assemblyBlock {
	var blocks []*assemblyBlock
	packages.Visit(loaded, nil, func(visited *packages.Package) {
		for _, path := range visited.OtherFiles {
			content, err := os.ReadFile(path)
			if err != nil || !strings.HasSuffix(path, ".s") {
				continue
			}
			block := &assemblyBlock{packagePath: visited.PkgPath}
			blocks = append(blocks, block)
			for _, line := range strings.Split(string(content), "\n") {
				var named []*ssa.Function
				for _, symbol := range assemblySymbol.FindAllStringSubmatch(line, -1) {
					// A name before the dot is a package path, whose slashes assembly writes as U+2215.
					owner := program.Package(visited.Types)
					if symbol[1] != "" {
						owner = program.ImportedPackage(strings.ReplaceAll(symbol[1], "∕", "/"))
					}
					// A <> symbol is the file's own.
					if owner != nil && symbol[3] != "<>" {
						named = append(named, owner.Func(symbol[2]))
					}
				}
				if strings.HasPrefix(line, "TEXT") {
					block = &assemblyBlock{packagePath: visited.PkgPath}
					blocks = append(blocks, block)
					if len(named) > 0 {
						block.function, named = named[0], named[1:]
					}
				}
				for _, function := range named {
					if function != nil {
						block.named = append(block.named, function)
					}
				}
				if !strings.HasPrefix(line, "#define") {
					block.systemCalls = append(block.systemCalls, assemblySystemCall.FindAllString(line, -1)...)
				}
			}
		}
	})
	return blocks
}
