"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { minify } = require("../minify_lua");
const lua = process.env.LUA || "/opt/homebrew/opt/lua@5.4/bin/lua";

const fixtures = {
  boolean_aliases: `
    local a,b,c=true,false,"untouched"
    local function values(flag)
      ${Array.from({length:40},(_,i)=>`if flag==${i} then return false,true,nil,false,true end`).join("\n")}
      return true,false,nil
    end
    for i=0,41 do local t=table.pack(values(i)); print(t.n,t[1],t[2],t[3],t[4],t[5]) end
    print(a,b,c,not false,not true,({[false]="no",[true]="yes"})[false])
  `,
  failure_tuple_arity: `
    local calls=0
    local function values() calls=calls+1; return 7,nil,9 end
    local function none() calls=calls+1 end
    local function outcome(n)
      ${Array.from({length: 96}, (_, i) => {
        const prefix = i % 2 ? "false" : "(nil)";
        const rest = ["values()", "(values())", "none()", "nil,values()"][i % 4];
        return `if n==${i} then return ${prefix} -- preserve comma boundaries\n, ${rest} end`;
      }).join("\n")}
    end
    for i=0,95 do local t=table.pack(outcome(i)); print(t.n,t[1],t[2],t[3],t[4],t[5],calls) end
  `,
  failure_tuple_nested_functions: `
    local output,pack=print,table.pack
    local __tuple_nil="source name",__tuple_false
    local _ENV={}
    local function outcome(n)
      ${Array.from({length: 60}, (_, i) =>
        `if n==${i} then return nil,function() return false,"reason-${i}",nil end end`).join("\n")}
    end
    for i=0,59 do local empty,callback=outcome(i);local t=pack(callback());output(empty,t.n,t[1],t[2],t[3]) end
  `,
  bitwise: "local a,b,c=1,nil,nil; print((a<<16)|((b or 0)<<8)|(c or 0), ((65536>>18)&0x3f)+1)",
  unary: "local a=7; print(~(a|2),(-a)^2,2^-2,17//(2+3))",
  floats: "local a,b,c=1e16,-1e16,1; print(a+(b+c),a*(b/c),a*(b*c))",
  multiple_returns: "local function f() return 1,2,3 end; local function g(...) print(select('#',...),...) end; g((f())); g(f()); local t={(f())}; print(#t)",
  varargs: "local function f(...) return (...) end; print(select('#',f(1,2)),f(1,2))",
  shadowing: "local outside=7; local function f(outside) local copy=outside; do local outside=outside+1; print(outside,copy) end; return outside end; print(f(3),outside)",
  recursion: "local function factorial(n) if n==0 then return 1 end return n*factorial(n-1) end; print(factorial(6))",
  environment: "local output=print; local _ENV={value=7}; local t={}; function t:m(value) return self,value end; output(t:m(value))",
  labels: "local n=0; ::again:: n=n+1; if n<3 then goto again end; print(n)",
  tokens: "local abc=1; print(abc .. .5,1 - -2,1 .. 'x',([=[s]=])) -- removed\n",
  large_integer: "print(0xffffffffffffffff,9223372036854775807,0x1p-3)",
  string_calls: "local function f(x) return x end; print(f 'same literal',f 'same literal',f 'same literal')",
  constant_scopes: "local a='repeated value'; local function f(a) return 'repeated value',a end; print(f('repeated value')); print(a,'repeated value')",
  field_names: `
    local repeated_property_name="not a key"
    local t={repeated_property_name=3}
    t.repeated_property_name=t.repeated_property_name+1
    print(t.repeated_property_name,t["repeated_property_name"],repeated_property_name)
  `,
  field_metamethods: `
    local t=setmetatable({}, {
      __index=function(_,key) print("read",key); return 4 end,
      __newindex=function(_,key,value) print("write",key,value) end,
    })
    t.repeated_property_name=t.repeated_property_name+1
    print(t.repeated_property_name,t.repeated_property_name)
  `,
  field_declarations_and_self: `
    local t={long_nested_property={}}
    function t.long_nested_property.long_method_name(self,v) return self,v end
    function t.long_nested_property:long_colon_method(v) return self,v end
    local child=t.long_nested_property
    local a,b=child:long_method_name(7)
    local c,d=child:long_colon_method(8)
    print(a==t.long_nested_property,b,c==t.long_nested_property,d)
    print(child.long_method_name==t.long_nested_property.long_method_name)
  `,
  field_evaluation_and_multireturn: `
    local count=0
    local t={long_property_name=9}
    local function value() count=count+1; return t,2 end
    print((value()).long_property_name,(value()).long_property_name,count);
    (value()).long_property_name=(value()).long_property_name+1
    print(t.long_property_name,count)
  `,
  method_varargs_and_shadowed_self: `
    self="global"
    local t={base=10}
    function t:add(value, ...) return self.base+value,select('#',...),... end
    function t:shadow(self, ...) return self,select('#',...),... end
    function t:capture() return function() return self==t end end
    print(t:add(2,3,4)); print(t:shadow("parameter",5)); print(t:capture()(),self)
  `,
  method_declaration_metamethods: `
    local values={}
    local child=setmetatable({}, {__newindex=function(_,k,v) print("set",k); values[k]=v end})
    local root=setmetatable({}, {__index=function(_,k) print("get",k); return child end})
    function root.child:method(v) return self==child,v end
    local received,value=values.method(child,9); print(received,value)
  `,
  nested_method_self_scope: `
    local self="outer"
    local t={}
    function t:method()
      local nested={}
      function nested:method() return self==nested end
      return self==t,nested:method()
    end
    print(t:method()); print(self)
  `,
};
// Avoid nondeterministic table addresses while checking implicit self binding.
fixtures.environment = fixtures.environment.replace("output(t:m(value))", "local a,b=t:m(value); output(a==t,b)");
for (const [name, source] of Object.entries(fixtures)) {
  test(name, () => {
    const original = spawnSync(lua, ["-e", source], { encoding: "utf8" });
    const output = minify(source);
    const compact = spawnSync(lua, ["-e", output], { encoding: "utf8" });
    assert.equal(original.status, 0, original.stderr);
    assert.equal(compact.status, 0, compact.stderr);
    assert.equal(compact.stdout, original.stdout);
    assert.equal(minify(source), output);
  });
}
test("nested operator combinations preserve values", () => {
  const operators = ["+", "-", "*", "//", "%", "<<", ">>", "|", "&", "~"];
  const statements = ["local function emit(f) local ok,value=pcall(f); print(ok,ok and tostring(value) or 'error') end"];
  for (const a of operators) for (const b of operators) {
    statements.push(`emit(function() return (19 ${a} 3) ${b} 2 end); emit(function() return 19 ${a} (3 ${b} 2) end)`);
  }
  const source = statements.join("\n");
  const original = spawnSync(lua, ["-e", source], { encoding: "utf8" });
  const compact = spawnSync(lua, ["-e", minify(source)], { encoding: "utf8" });
  assert.equal(original.status, 0, original.stderr);
  assert.equal(compact.status, 0, compact.stderr);
  assert.equal(compact.stdout, original.stdout);
});

test("literal aliases keep Lua chunk locals within the limit", () => {
  const declarations = Array.from({ length: 130 }, (_, i) => `local input${i}=${i}`);
  const fields = Array.from({ length: 100 }, (_, i) => `repeated_property_number_${i}=${i}`);
  const reads = Array.from({ length: 100 }, (_, i) =>
    `total=total+t.repeated_property_number_${i}+t.repeated_property_number_${i}`);
  const source = declarations.join("\n") + `\nlocal t={${fields.join(",")}}; local total=0;\n` +
    reads.join("\n") + "\nprint(total,input0,input129)";
  const original = spawnSync(lua, ["-e", source], { encoding: "utf8" });
  const compact = spawnSync(lua, ["-e", minify(source)], { encoding: "utf8" });
  assert.equal(original.status, 0, original.stderr);
  assert.equal(compact.status, 0, compact.stderr);
  assert.equal(compact.stdout, original.stdout);
});

test("nested numeric and generic loops reserve their hidden compiler locals", () => {
  const locals = Array.from({length: 145}, (_, i) => `local input${i}=${i};`).join("");
  const values = Array.from({length: 60}, (_, i) => `repeated_property_number_${i}=${i}`).join(",");
  const reads = Array.from({length: 60}, (_, i) => `n=n+t.repeated_property_number_${i};`).join("");
  const source = locals + `local t={${values}};local n=0;` +
    `for a=1,1 do for b=1,1 do for c,d in pairs({1}) do for e,f in pairs({1}) do ${reads}` +
    `n=n+a+b+c+d+e+f;end end end end; print(n,input0,input144)`;
  const original = spawnSync(lua, ["-e", source], {encoding:"utf8"});
  const compact = spawnSync(lua, ["-e", minify(source)], {encoding:"utf8"});
  assert.equal(original.status, 0, original.stderr);
  assert.equal(compact.status, 0, compact.stderr);
  assert.equal(compact.stdout, original.stdout);
});
