// Copyright 2026 The Outline Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package xray

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"slices"
	"strings"
	"testing"
)

// The app is compiled against these names, and no switch of a trial may come back into the library.
// Parameter names count: they are part of the Objective-C names.
var exportedInterface = []string{
	"func CancelProbe()",
	"func NetworkChanged()",
	"func ProbeRunning(timeoutMs int) *ProbeResult",
	"func Start(configJSON string, tunFd int) *platerrors.PlatformError",
	"func Stats() *StatsResult",
	"func Stop() *platerrors.PlatformError",
	"func Test(configJSON string) *platerrors.PlatformError",
	"func Version() string",
	"type ProbeResult struct{Kind string; Message string; DurationMs int64}",
	"type StatsResult struct{Uplink int64; Downlink int64; Running bool}",
}

func TestExportedInterface(t *testing.T) {
	packages, err := parser.ParseDir(token.NewFileSet(), ".", func(file fs.FileInfo) bool {
		return !strings.HasSuffix(file.Name(), "_test.go")
	}, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, file := range packages["xray"].Files {
		for _, decl := range file.Decls {
			got = append(got, exported(decl)...)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, exportedInterface) {
		t.Fatalf("the exported interface is\n%s\nwant\n%s",
			strings.Join(got, "\n"), strings.Join(exportedInterface, "\n"))
	}
}

// exported returns the exported names of a declaration with their types.
func exported(decl ast.Decl) (names []string) {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		if !d.Name.IsExported() {
			return nil
		}
		receiver := ""
		if d.Recv != nil {
			receiver = types.ExprString(d.Recv.List[0].Type)
			if !ast.IsExported(strings.TrimPrefix(receiver, "*")) {
				return nil
			}
			receiver = "(" + receiver + ") "
		}
		return []string{"func " + receiver + d.Name.Name + strings.TrimPrefix(types.ExprString(d.Type), "func")}
	case *ast.GenDecl:
		for _, spec := range d.Specs {
			switch s := spec.(type) {
			case *ast.TypeSpec:
				if s.Name.IsExported() {
					names = append(names, "type "+s.Name.Name+" "+typeText(s.Type))
				}
			case *ast.ValueSpec:
				for _, name := range s.Names {
					if name.IsExported() {
						names = append(names, d.Tok.String()+" "+name.Name)
					}
				}
			}
		}
	}
	return names
}

// typeText writes a struct with one entry per field, however its fields are grouped in the source.
func typeText(expr ast.Expr) string {
	s, ok := expr.(*ast.StructType)
	if !ok {
		return types.ExprString(expr)
	}
	var fields []string
	for _, field := range s.Fields.List {
		if len(field.Names) == 0 {
			fields = append(fields, types.ExprString(field.Type))
		}
		for _, name := range field.Names {
			fields = append(fields, name.Name+" "+types.ExprString(field.Type))
		}
	}
	return "struct{" + strings.Join(fields, "; ") + "}"
}
