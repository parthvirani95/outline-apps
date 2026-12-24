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

package platerrors

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/require"
)

// gobind silently leaves out a constant whose type is the alias ErrorCode, and then the app cannot name
// the error. The compiler sees no difference, so this reads the source.
func TestErrorCodesAreStringConstants(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "error_code.go", nil, parser.SkipObjectResolution)
	require.NoError(t, err)
	count := 0
	for _, decl := range file.Decls {
		group, ok := decl.(*ast.GenDecl)
		if !ok || group.Tok != token.CONST {
			continue
		}
		for _, spec := range group.Specs {
			constant := spec.(*ast.ValueSpec)
			for _, name := range constant.Names {
				count++
				typeName, ok := constant.Type.(*ast.Ident)
				require.True(t, ok && typeName.Name == "string", "%s must be declared as string", name.Name)
			}
		}
	}
	require.GreaterOrEqual(t, count, 16)
}
