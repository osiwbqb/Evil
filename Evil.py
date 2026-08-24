#!/usr/bin/env python3
# NileSec 0.1 - cybersecurity-oriented scripting language
# Defensive security, CTFs, local analysis, automation, and authorized testing.

import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import re
import sys
import urllib.parse
from dataclasses import dataclass


# ========================= Errors ============================

class NileSecError(Exception):
    def __init__(self, message, line=None, column=None):
        self.message = message
        self.line = line
        self.column = column
        where = ""
        if line is not None:
            where = f"line {line}"
            if column is not None:
                where += f", column {column}"
        super().__init__(f"{where}: {message}" if where else message)


class LexerError(NileSecError): pass
class ParserError(NileSecError): pass
class TypeErrorNile(NileSecError): pass
class RuntimeErrorNile(NileSecError): pass


class ReturnSignal(Exception):
    def __init__(self, value):
        self.value = value


# ========================= Tokens ============================

@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    line: int
    column: int


KEYWORDS = {
    "let":"LET", "const":"CONST", "fn":"FN", "return":"RETURN",
    "if":"IF", "else":"ELSE", "while":"WHILE", "for":"FOR",
    "in":"IN", "true":"TRUE", "false":"FALSE", "nil":"NIL",
    "and":"AND", "or":"OR", "not":"NOT"
}


# ========================== Lexer ============================

class Lexer:
    TWO = {"==":"EQ","!=":"NE","<=":"LE",">=":"GE","->":"ARROW",
           "&&":"AND","||":"OR"}
    ONE = {"+":"PLUS","-":"MINUS","*":"STAR","/":"SLASH","%":"MOD",
           "=":"ASSIGN","<":"LT",">":"GT","!":"BANG","(":"LPAREN",
           ")":"RPAREN","{":"LBRACE","}":"RBRACE","[":"LBRACKET",
           "]":"RBRACKET",",":"COMMA",".":"DOT",":":"COLON",";":"SEMICOLON"}

    def __init__(self, text):
        self.text, self.i, self.line, self.col = text, 0, 1, 1

    def peek(self, n=0):
        p = self.i + n
        return self.text[p] if p < len(self.text) else ""

    def advance(self):
        c = self.peek()
        if not c: return ""
        self.i += 1
        if c == "\n": self.line, self.col = self.line + 1, 1
        else: self.col += 1
        return c

    def skip(self):
        while True:
            while self.peek() and self.peek().isspace(): self.advance()
            if self.peek() == "/" and self.peek(1) == "/":
                while self.peek() and self.peek() != "\n": self.advance()
                continue
            if self.peek() == "/" and self.peek(1) == "*":
                line, col = self.line, self.col
                self.advance(); self.advance()
                while self.peek():
                    if self.peek() == "*" and self.peek(1) == "/":
                        self.advance(); self.advance(); break
                    self.advance()
                else: raise LexerError("unterminated comment", line, col)
                continue
            break

    def identifier(self):
        line, col, out = self.line, self.col, []
        while self.peek() and (self.peek().isalnum() or self.peek() == "_"):
            out.append(self.advance())
        value = "".join(out)
        return Token(KEYWORDS.get(value, "IDENT"), value, line, col)

    def number(self):
        line, col, out = self.line, self.col, []
        while self.peek().isdigit(): out.append(self.advance())
        if self.peek() == "." and self.peek(1).isdigit():
            out.append(self.advance())
            while self.peek().isdigit(): out.append(self.advance())
        return Token("NUMBER", "".join(out), line, col)

    def string(self):
        line, col, out = self.line, self.col, []
        self.advance()
        esc = {"n":"\n","r":"\r","t":"\t","\\":"\\",'"':'"'}
        while self.peek():
            c = self.advance()
            if c == '"': return Token("STRING", "".join(out), line, col)
            if c == "\\": out.append(esc.get(self.advance(), ""))
            else: out.append(c)
        raise LexerError("unterminated string", line, col)

    def tokenize(self):
        out = []
        while self.i < len(self.text):
            self.skip()
            if self.i >= len(self.text): break
            line, col, c = self.line, self.col, self.peek()
            if c.isalpha() or c == "_": out.append(self.identifier()); continue
            if c.isdigit(): out.append(self.number()); continue
            if c == '"': out.append(self.string()); continue
            pair = c + self.peek(1)
            if pair in self.TWO:
                self.advance(); self.advance()
                out.append(Token(self.TWO[pair], pair, line, col)); continue
            if c in self.ONE:
                self.advance(); out.append(Token(self.ONE[c], c, line, col)); continue
            raise LexerError(f"unexpected character {c!r}", line, col)
        out.append(Token("EOF", "", self.line, self.col))
        return out


# =========================== AST =============================

@dataclass
class Program: statements: list
@dataclass
class Literal: value: object
@dataclass
class Variable: name: str
@dataclass
class ListExpr: items: list
@dataclass
class MapExpr: items: list
@dataclass
class Unary: op: str; expr: object
@dataclass
class Binary: left: object; op: str; right: object
@dataclass
class Call: callee: object; args: list
@dataclass
class Member: obj: object; name: str
@dataclass
class Index: obj: object; index: object
@dataclass
class Let: name: str; expr: object; const: bool; type_name: object
@dataclass
class Assign: target: object; expr: object
@dataclass
class ExprStmt: expr: object
@dataclass
class Block: statements: list
@dataclass
class If: condition: object; body: Block; otherwise: object
@dataclass
class While: condition: object; body: Block
@dataclass
class For: name: str; iterable: object; body: Block
@dataclass
class Param: name: str; type_name: object
@dataclass
class Function: name: str; params: list; return_type: object; body: Block
@dataclass
class Return: expr: object


# ========================== Parser ===========================

class Parser:
    PREC = {"OR":1,"AND":2,"EQ":3,"NE":3,"LT":4,"LE":4,"GT":4,"GE":4,
            "PLUS":5,"MINUS":5,"STAR":6,"SLASH":6,"MOD":6}

    def __init__(self, tokens): self.tokens, self.i = tokens, 0
    def cur(self): return self.tokens[self.i]
    def check(self, kind): return self.cur().kind == kind
    def advance(self):
        t = self.cur()
        if t.kind != "EOF": self.i += 1
        return t
    def match(self, *kinds):
        if self.cur().kind in kinds: return self.advance()
        return None
    def expect(self, kind):
        if self.check(kind): return self.advance()
        t = self.cur(); raise ParserError(f"expected {kind}, got {t.kind}", t.line, t.column)

    def parse(self):
        out = []
        while not self.check("EOF"): out.append(self.statement())
        return Program(out)

    def statement(self):
        if self.match("LET"): return self.let(False)
        if self.match("CONST"): return self.let(True)
        if self.match("FN"): return self.function()
        if self.match("IF"): return self.if_stmt()
        if self.match("WHILE"): return While(self.expression(), self.block())
        if self.match("FOR"):
            n = self.expect("IDENT").value; self.expect("IN")
            return For(n, self.expression(), self.block())
        if self.match("RETURN"):
            e = None if self.check("SEMICOLON") or self.check("RBRACE") else self.expression()
            self.match("SEMICOLON"); return Return(e)
        if self.check("LBRACE"): return self.block()
        e = self.expression()
        if self.match("ASSIGN"):
            v = self.expression(); self.match("SEMICOLON"); return Assign(e, v)
        self.match("SEMICOLON"); return ExprStmt(e)

    def let(self, const):
        n = self.expect("IDENT").value; typ = None
        if self.match("COLON"): typ = self.expect("IDENT").value
        self.expect("ASSIGN"); e = self.expression(); self.match("SEMICOLON")
        return Let(n, e, const, typ)

    def function(self):
        n = self.expect("IDENT").value; self.expect("LPAREN"); params = []
        if not self.check("RPAREN"):
            while True:
                pn = self.expect("IDENT").value; pt = None
                if self.match("COLON"): pt = self.expect("IDENT").value
                params.append(Param(pn, pt))
                if not self.match("COMMA"): break
        self.expect("RPAREN"); ret = None
        if self.match("ARROW"): ret = self.expect("IDENT").value
        return Function(n, params, ret, self.block())

    def block(self):
        self.expect("LBRACE"); out = []
        while not self.check("RBRACE") and not self.check("EOF"):
            out.append(self.statement())
        self.expect("RBRACE"); return Block(out)

    def if_stmt(self):
        c = self.expression(); b = self.block()
        return If(c, b, self.block() if self.match("ELSE") else None)

    def expression(self): return self.binary(0)

    def binary(self, minimum):
        left = self.unary()
        while self.cur().kind in self.PREC and self.PREC[self.cur().kind] >= minimum:
            op = self.advance().kind; right = self.binary(self.PREC[op] + 1)
            left = Binary(left, op, right)
        return left

    def unary(self):
        if self.match("MINUS"): return Unary("MINUS", self.unary())
        if self.match("BANG","NOT"): return Unary("NOT", self.unary())
        return self.postfix()

    def postfix(self):
        e = self.primary()
        while True:
            if self.match("LPAREN"):
                args = []
                if not self.check("RPAREN"):
                    while True:
                        args.append(self.expression())
                        if not self.match("COMMA"): break
                self.expect("RPAREN"); e = Call(e, args)
            elif self.match("DOT"): e = Member(e, self.expect("IDENT").value)
            elif self.match("LBRACKET"):
                i = self.expression(); self.expect("RBRACKET"); e = Index(e, i)
            else: break
        return e

    def primary(self):
        t = self.cur()
        if self.match("NUMBER"): return Literal(float(t.value) if "." in t.value else int(t.value))
        if self.match("STRING"): return Literal(t.value)
        if self.match("TRUE"): return Literal(True)
        if self.match("FALSE"): return Literal(False)
        if self.match("NIL"): return Literal(None)
        if self.match("IDENT"): return Variable(t.value)
        if self.match("LPAREN"):
            e = self.expression(); self.expect("RPAREN"); return e
        if self.match("LBRACKET"):
            a = []
            if not self.check("RBRACKET"):
                while True:
                    a.append(self.expression())
                    if not self.match("COMMA"): break
            self.expect("RBRACKET"); return ListExpr(a)
        if self.match("LBRACE"):
            a = []
            if not self.check("RBRACE"):
                while True:
                    k = self.expression(); self.expect("COLON"); v = self.expression()
                    a.append((k,v))
                    if not self.match("COMMA"): break
            self.expect("RBRACE"); return MapExpr(a)
        raise ParserError(f"unexpected {t.kind}", t.line, t.column)


# ======================= Runtime / Types =====================

class Types:
    @staticmethod
    def name(v):
        if v is None: return "Nil"
        if isinstance(v, bool): return "Bool"
        if isinstance(v, int): return "Int"
        if isinstance(v, float): return "Float"
        if isinstance(v, str): return "String"
        if isinstance(v, list): return "List"
        if isinstance(v, dict): return "Map"
        if callable(v): return "Function"
        return type(v).__name__

    @classmethod
    def ok(cls, v, expected):
        if not expected or expected == "Any": return True
        if expected == "Number": return cls.name(v) in ("Int","Float")
        return cls.name(v) == expected


@dataclass
class Binding:
    value: object
    constant: bool = False
    type_name: object = None


class Environment:
    def __init__(self, parent=None): self.parent, self.values = parent, {}
    def define(self, name, value, constant=False, type_name=None):
        if name in self.values: raise RuntimeErrorNile(f"name '{name}' exists")
        if not Types.ok(value, type_name):
            raise TypeErrorNile(f"{name}: expected {type_name}, got {Types.name(value)}")
        self.values[name] = Binding(value, constant, type_name)
    def get(self, name):
        if name in self.values: return self.values[name].value
        if self.parent: return self.parent.get(name)
        raise RuntimeErrorNile(f"undefined name '{name}'")
    def assign(self, name, value):
        if name in self.values:
            b = self.values[name]
            if b.constant: raise RuntimeErrorNile(f"'{name}' is constant")
            if not Types.ok(value, b.type_name):
                raise TypeErrorNile(f"{name}: expected {b.type_name}, got {Types.name(value)}")
            b.value = value; return
        if self.parent: self.parent.assign(name, value); return
        raise RuntimeErrorNile(f"undefined name '{name}'")


class NileFunction:
    def __init__(self, node, closure, vm): self.node, self.closure, self.vm = node, closure, vm
    def __call__(self, *args):
        if len(args) != len(self.node.params): raise RuntimeErrorNile("wrong argument count")
        env = Environment(self.closure)
        for p, v in zip(self.node.params, args):
            if not Types.ok(v, p.type_name):
                raise TypeErrorNile(f"{p.name}: expected {p.type_name}, got {Types.name(v)}")
            env.define(p.name, v, type_name=p.type_name)
        try: self.vm.block(self.node.body, env)
        except ReturnSignal as r:
            if not Types.ok(r.value, self.node.return_type):
                raise TypeErrorNile(f"{self.node.name}: bad return type")
            return r.value
        return None


# ====================== Interpreter ===========================

class Interpreter:
    def __init__(self):
        self.global_env = Environment(); self.env = self.global_env; self.install()

    def builtin(self, name, fn): self.global_env.define(name, fn, constant=True)

    def install(self):
        self.builtin("print", print); self.builtin("len", len)
        self.builtin("type", Types.name); self.builtin("str", str)
        self.builtin("int", int); self.builtin("float", float)
        self.builtin("range", lambda *x: list(range(*x)))
        self.builtin("json_encode", lambda x: json.dumps(x, ensure_ascii=False))
        self.builtin("json_decode", json.loads)
        self.builtin("sha256", lambda x: self.digest("sha256", x))
        self.builtin("sha512", lambda x: self.digest("sha512", x))
        self.builtin("md5", lambda x: self.digest("md5", x))
        self.builtin("hmac_sha256", self.hmac_sha256)
        self.builtin("base64_encode", lambda x: base64.b64encode(self.bytes(x)).decode())
        self.builtin("base64_decode", self.b64decode)
        self.builtin("hex_encode", lambda x: self.bytes(x).hex())
        self.builtin("hex_decode", self.hexdecode)
        self.builtin("url_parse", self.url_parse)
        self.builtin("regex_match", self.regex_match)
        self.builtin("ip_info", self.ip_info)
        self.builtin("fingerprint", self.fingerprint)

    @staticmethod
    def bytes(v):
        if isinstance(v, bytes): return v
        if isinstance(v, str): return v.encode()
        raise RuntimeErrorNile("expected String")

    def digest(self, algo, v):
        data = self.bytes(v)
        if algo == "md5": return hashlib.md5(data, usedforsecurity=False).hexdigest()
        return hashlib.new(algo, data).hexdigest()

    def hmac_sha256(self, key, value):
        return hmac.new(self.bytes(key), self.bytes(value), hashlib.sha256).hexdigest()

    def b64decode(self, value):
        try: return base64.b64decode(value, validate=True).decode()
        except Exception as e: raise RuntimeErrorNile("invalid Base64") from e

    def hexdecode(self, value):
        try: return bytes.fromhex(value).decode()
        except Exception as e: raise RuntimeErrorNile("invalid hex") from e

    @staticmethod
    def url_parse(value):
        p = urllib.parse.urlparse(value)
        return {"scheme":p.scheme,"host":p.hostname or "","port":p.port or "",
                "path":p.path,"query":p.query,"fragment":p.fragment}

    @staticmethod
    def regex_match(pattern, value):
        try: return re.search(pattern, value) is not None
        except re.error as e: raise RuntimeErrorNile(str(e)) from e

    @staticmethod
    def ip_info(value):
        try:
            ip = ipaddress.ip_address(value)
            return {"version":ip.version,"private":ip.is_private,
                    "loopback":ip.is_loopback,"global":ip.is_global}
        except ValueError as e: raise RuntimeErrorNile("invalid IP") from e

    def fingerprint(self, value):
        data = self.bytes(value)
        return {"length":len(data),"sha256":self.digest("sha256",data),
                "sha512":self.digest("sha512",data)}

    def run(self, program):
        result = None
        for s in program.statements: result = self.statement(s)
        return result

    def block(self, block, env):
        old = self.env; self.env = env
        try:
            result = None
            for s in block.statements: result = self.statement(s)
            return result
        finally: self.env = old

    def statement(self, s):
        if isinstance(s, Let):
            v = self.eval(s.expr); self.env.define(s.name,v,s.const,s.type_name); return v
        if isinstance(s, Assign):
            v = self.eval(s.expr); self.assign(s.target,v); return v
        if isinstance(s, ExprStmt): return self.eval(s.expr)
        if isinstance(s, Block): return self.block(s,Environment(self.env))
        if isinstance(s, If):
            if self.truth(self.eval(s.condition)): return self.block(s.body,Environment(self.env))
            if s.otherwise: return self.block(s.otherwise,Environment(self.env))
            return None
        if isinstance(s, While):
            guard = 0
            while self.truth(self.eval(s.condition)):
                self.block(s.body,Environment(self.env)); guard += 1
                if guard > 10_000_000: raise RuntimeErrorNile("loop safety limit exceeded")
            return None
        if isinstance(s, For):
            for item in self.eval(s.iterable):
                env = Environment(self.env); env.define(s.name,item); self.block(s.body,env)
            return None
        if isinstance(s, Function):
            fn = NileFunction(s,self.env,self); self.env.define(s.name,fn,constant=True,type_name="Function"); return fn
        if isinstance(s, Return): raise ReturnSignal(None if s.expr is None else self.eval(s.expr))
        raise RuntimeErrorNile("unknown statement")

    def eval(self, e):
        if isinstance(e, Literal): return e.value
        if isinstance(e, Variable): return self.env.get(e.name)
        if isinstance(e, ListExpr): return [self.eval(x) for x in e.items]
        if isinstance(e, MapExpr): return {self.eval(k):self.eval(v) for k,v in e.items}
        if isinstance(e, Unary):
            v = self.eval(e.expr)
            if e.op == "MINUS": self.number(v); return -v
            return not self.truth(v)
        if isinstance(e, Binary): return self.binary(e)
        if isinstance(e, Call):
            fn = self.eval(e.callee)
            if not callable(fn): raise RuntimeErrorNile("value is not callable")
            return fn(*[self.eval(x) for x in e.args])
        if isinstance(e, Member):
            obj = self.eval(e.obj)
            if isinstance(obj,dict) and e.name in obj: return obj[e.name]
            if hasattr(obj,e.name): return getattr(obj,e.name)
            raise RuntimeErrorNile(f"member '{e.name}' not found")
        if isinstance(e, Index):
            try: return self.eval(e.obj)[self.eval(e.index)]
            except Exception as ex: raise RuntimeErrorNile("invalid index") from ex
        raise RuntimeErrorNile("unknown expression")

    def binary(self, e):
        if e.op == "AND":
            a = self.eval(e.left); return self.truth(self.eval(e.right)) if self.truth(a) else False
        if e.op == "OR":
            a = self.eval(e.left); return True if self.truth(a) else self.truth(self.eval(e.right))
        a,b = self.eval(e.left),self.eval(e.right)
        if e.op == "PLUS": return a+b
        if e.op == "MINUS": self.number(a);self.number(b);return a-b
        if e.op == "STAR": return a*b
        if e.op == "SLASH":
            self.number(a);self.number(b)
            if b == 0: raise RuntimeErrorNile("division by zero")
            return a/b
        if e.op == "MOD": self.number(a);self.number(b);return a%b
        return {"EQ":a==b,"NE":a!=b,"LT":a<b,"LE":a<=b,"GT":a>b,"GE":a>=b}[e.op]

    def assign(self, target, value):
        if isinstance(target,Variable): self.env.assign(target.name,value); return
        if isinstance(target,Index): self.eval(target.obj)[self.eval(target.index)] = value; return
        if isinstance(target,Member):
            obj=self.eval(target.obj)
            if isinstance(obj,dict): obj[target.name]=value; return
        raise RuntimeErrorNile("invalid assignment")

    @staticmethod
    def truth(v): return bool(v)

    @staticmethod
    def number(v):
        if not isinstance(v,(int,float)) or isinstance(v,bool):
            raise TypeErrorNile(f"expected number, got {Types.name(v)}")


# ======================== Public API ==========================

VERSION = "0.1.0"

def compile_source(source):
    return Parser(Lexer(source).tokenize()).parse()

def run_source(source, vm=None):
    vm = vm or Interpreter()
    return vm.run(compile_source(source))


# =========================== CLI ==============================

def run_file(name):
    try:
        with open(name,encoding="utf-8") as f: run_source(f.read())
        return 0
    except Exception as e:
        print(f"nilesec: {e}",file=sys.stderr); return 1

def check_file(name):
    try:
        with open(name,encoding="utf-8") as f: p=compile_source(f.read())
        print(f"OK: {name} ({len(p.statements)} statements)"); return 0
    except Exception as e:
        print(f"nilesec: {e}",file=sys.stderr); return 1

def repl():
    print(f"NileSec {VERSION} REPL")
    print("Commands: :help :version :quit")
    vm=Interpreter()
    while True:
        try: line=input("nile> ")
        except (EOFError,KeyboardInterrupt): print(); return 0
        if line.strip()==":quit": return 0
        if line.strip()==":version": print(VERSION); continue
        if line.strip()==":help": print(":help  :version  :quit"); continue
        if not line.strip(): continue
        try:
            value=vm.run(compile_source(line))
            if value is not None: print(value)
        except Exception as e: print(f"nilesec: {e}")

def main(argv=None):
    p=argparse.ArgumentParser(prog="nilesec")
    p.add_argument("--version",action="version",version=f"NileSec {VERSION}")
    sub=p.add_subparsers(dest="cmd")
    r=sub.add_parser("run"); r.add_argument("file")
    c=sub.add_parser("check"); c.add_argument("file")
    sub.add_parser("repl")
    a=p.parse_args(argv)
    if a.cmd=="run": return run_file(a.file)
    if a.cmd=="check": return check_file(a.file)
    if a.cmd=="repl": return repl()
    p.print_help(); return 0


if __name__=="__main__":
    raise SystemExit(main())
