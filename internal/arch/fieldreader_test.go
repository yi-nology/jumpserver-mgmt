package arch_test

// 守卫：取线上字段不许直调 convert.AnyToStr（AGENTS.md §2.1）。
//
// ⚠️ 这条守卫管的是**口径统一**，不是修 bug：上游 convert.AnyToStr 自
// oekit/pkg #295 起对 nil 已经返回空串（此前才渲染成 "<nil>"），所以「缺席
// 字段读成四个字符」在无类型 nil 上今天已经不会发生。直调它少的是 jmsapi.Str
// 多做的两件事：
//
//   - 指针 deref：非 nil 的 *string/*bool/*int32/… 会被 AnyToStr 渲染成地址
//     （0x…）—— 既不是值也不是缺席的第三种答案；
//   - "<nil>" 归一：未覆盖的 nil 指针类型、以及字段值恰为字面量 "<nil>" 的
//     情况，一律读成 ""。
//
// 同一行里一半字段走 Str、一半走 AnyToStr，缺席的渲染方式就不一致 —— 两套
// 读取口径并存比一种更糟，所以这条守卫盯的是「别再直调」。
//
// ⚠️ 为什么这条守卫的**体**在本仓自己身上：底座 kit 的 pkg/arch 里没有对应的体，
// 而判据是**本仓的目录**（答复从 biz/handler 交出来，领域仓储在
// internal/repository，领域规则在 internal/service，装配在 biz/router）——
// 只有这一处需要它，抄进底座就是给另一个服务多一份它用不上的判据。
//
// ⚠️ 它扫的是 **AST**，不是文本：仓里有几处注释**点名** convert.AnyToStr 来解释
// 「为什么不用它」（onboarding.go / network.go / mappings_test.go），那是文档，
// 不是违规。文本扫描会把它们判红，守卫就会被人关掉。
//
// ⚠️ 它认的是**导入名**而不是字面的 `convert.`：给 import 起个别名
// （cv "…/pkg/convert"）就绕得过只认字面的守卫，而绕过去的那处照样读不到
// jmsapi 的口径（指针 deref / "<nil>" 归一）。点导入同样判红。
import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/yi-nology/jumpserver-kit/pkg/arch"
)

// fieldReaderDirs 是「取线上字段」发生的四棵树。
//
// ⚠️ internal/service 与 biz/router 是审阅补进来的：前者读线上字段（会话的
// error_reason、命令过滤组的 content），后者在测试里读 fake bastion 的答复 ——
// 只盯两棵树时，漏掉的那棵照样可以直调。
var fieldReaderDirs = []string{"biz/handler", "internal/repository", "internal/service", "biz/router"}

// rawConverterImport 是第二套读取口径所在的转换包。
const rawConverterImport = "github.com/oekit/pkg/convert"

// rawConverterFunc 是它里面不许直调的那个函数。
const rawConverterFunc = "AnyToStr"

// TestTheFieldsAreNotReadWithTheRawConverter 让「一个仓只有一套字段读取口径」
// 这件事不再靠人记得。
func TestTheFieldsAreNotReadWithTheRawConverter(t *testing.T) {
	root := managementRoot(t)
	for _, dir := range fieldReaderDirs {
		abs := filepath.Join(root, dir)
		if _, err := os.Stat(abs); err != nil {
			t.Fatalf("%s is gone: this guard would pass on nothing (%v)", dir, err)
		}
		if err := checkNoRawConverter(t, root, abs); err != nil {
			t.Fatalf("scan %s: %v", dir, err)
		}
	}
}

// checkNoRawConverter 扫一棵树，报出每一处直调。
func checkNoRawConverter(t *testing.T, root, dir string) error {
	t.Helper()
	fset := token.NewFileSet()
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		if dotImported(f) {
			t.Errorf("%s dot-imports %s: a call that carries no package name is the "+
				"hardest one to see, and it reads fields through the second vocabulary all the same",
				arch.Relative(root, path), rawConverterImport)
		}
		local := rawConverterNames(f)
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != rawConverterFunc {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok || !local[ident.Name] {
				return true
			}
			pos := fset.Position(sel.Pos())
			t.Errorf("%s:%d reads a field with %s.%s: that is the second reader vocabulary — "+
				"jmsapi.Str also derefs pointers (this one renders a non-nil *string as an "+
				"address) and normalises a literal \"<nil>\" to \"\". Read it with jmsapi.Str "+
				"(or jmsapi.FieldStr for an optional field) instead.",
				arch.Relative(root, path), pos.Line, ident.Name, rawConverterFunc)
			return true
		})
		return nil
	})
}

// rawConverterNames 返回这个文件里指向那个转换包的**本地名字**。
//
// ⚠️ 默认名是包名 convert；import 起了别名就用别名；点导入没有名字可用
// ⇒ 记成 "."，而 "." 永远匹配不上一个标识符 —— 所以点导入要单独判红。
func rawConverterNames(f *ast.File) map[string]bool {
	names := map[string]bool{}
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil || path != rawConverterImport {
			continue
		}
		if imp.Name == nil {
			names["convert"] = true
			continue
		}
		names[imp.Name.Name] = true
	}
	return names
}

// dotImported 报告这个文件是不是**点导入**了那个转换包（那样调用连名字都不带，
// 最难被人看见 ⇒ 单独判红）。
func dotImported(f *ast.File) bool {
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil || path != rawConverterImport {
			continue
		}
		if imp.Name != nil && imp.Name.Name == "." {
			return true
		}
	}
	return false
}
