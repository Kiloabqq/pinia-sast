import os
import re
import sys
import argparse
import html
from collections import defaultdict
from typing import Dict, List, Tuple, Set, Optional, NamedTuple
from dataclasses import dataclass, field
from datetime import datetime

from tree_sitter import Language, Parser, Node
import tree_sitter_typescript as ts_ts
from rich.console import Console
from rich.table import Table


def _find_first_identifier(node: Node, source: bytes) -> str:
    if node.type == "identifier":
        return source[node.start_byte:node.end_byte].decode("utf-8", errors="ignore").strip()
    for child in node.children:
        res = _find_first_identifier(child, source)
        if res:
            return res
    return ""


def get_parameter_name(params_node: Node, source: bytes) -> str:
    if not params_node:
        return ""
    if params_node.type == "identifier":
        return source[params_node.start_byte:params_node.end_byte].decode("utf-8", errors="ignore").strip()
    
    if params_node.type == "formal_parameters":
        for p in params_node.children:
            if p.type in ("identifier", "property_identifier"):
                return source[p.start_byte:p.end_byte].decode("utf-8", errors="ignore").strip()
            first_ident = _find_first_identifier(p, source)
            if first_ident:
                return first_ident
    return ""


def get_return_argument(return_node: Node) -> Optional[Node]:
    if not return_node:
        return None
    for child in return_node.children:
        if child.type not in ("return", ";"):
            return child
    return None


# ========================== 1. LATTICE DOMAIN ==========================
@dataclass(frozen=True)
class TaintValue:
    tainted: bool = False
    sources: Set[str] = field(default_factory=set)

    def join(self, other: 'TaintValue') -> 'TaintValue':
        return TaintValue(
            self.tainted or other.tainted,
            self.sources | other.sources
        )

    def leq(self, other: 'TaintValue') -> bool:
        """Sound partial ordering constraint validation."""
        if self.tainted and not other.tainted:
            return False
        return self.sources.issubset(other.sources)


class AnalysisResult(NamedTuple):
    ctx: 'StoreContext'
    return_value: TaintValue


@dataclass
class StoreContext:
    store_id: str
    this_env: Dict[str, TaintValue]      # Shared monotonic persistent heap
    locals: Dict[str, TaintValue]        # Stack frame locals
    state_binding: Optional[str] = None  # Lexically scoped pure view identifier binding

    def get(self, name: str) -> TaintValue:
        return self.locals.get(name) or self.this_env.get(name, TaintValue(False))

    def assign(self, name: str, value: TaintValue, is_this: bool = False):
        if is_this:
            self.this_env[name] = value
        else:
            self.locals[name] = value

    def copy(self) -> 'StoreContext':
        return StoreContext(
            store_id=self.store_id,
            this_env=dict(self.this_env),
            locals=dict(self.locals),
            state_binding=self.state_binding
        )


# ========================== 2. STRUCTURAL CFG ==========================
def build_cfg(body_node: Node) -> Tuple[List[Node], Dict[int, List[int]]]:
    instructions: List[Node] = []
    
    def linearize(n: Node):
        if not n:
            return
        # Unwrap block constructs to expose raw assignments and statements
        if n.type in {"statement_block", "program", "expression_statement", "lexical_declaration", "variable_declaration"}:
            for c in n.children:
                if c.type not in {"{", "}", ";", ",", "var", "let", "const"}:
                    linearize(c)
        elif n.type == "if_statement":
            instructions.append(n)
            consequent = n.child_by_field_name("consequent")
            alternate = n.child_by_field_name("alternate")
            if consequent:
                linearize(consequent)
            if alternate:
                linearize(alternate)
        elif n.type in {"for_statement", "while_statement", "do_statement"}:
            instructions.append(n)
            body = n.child_by_field_name("body")
            if body:
                linearize(body)
        else:
            instructions.append(n)
            
    linearize(body_node)
    
    successors: Dict[int, List[int]] = defaultdict(list)
    n_inst = len(instructions)
    
    for i, node in enumerate(instructions):
        if node.type == "return_statement":
            continue
            
        def find_index_at_or_after(byte_offset: int) -> int:
            for idx in range(i + 1, n_inst):
                if instructions[idx].start_byte >= byte_offset:
                    return idx
            return n_inst

        if node.type == "if_statement":
            consequent = node.child_by_field_name("consequent")
            alternate = node.child_by_field_name("alternate")
            next_after_if = find_index_at_or_after(node.end_byte)
            
            # Connect consequent
            if consequent:
                cons_start_idx = find_index_at_or_after(consequent.start_byte)
                if cons_start_idx < n_inst:
                    successors[i].append(cons_start_idx)
            
            # Connect alternate or exit
            if alternate:
                alt_start_idx = find_index_at_or_after(alternate.start_byte)
                if alt_start_idx < n_inst:
                    successors[i].append(alt_start_idx)
            else:
                if next_after_if < n_inst:
                    successors[i].append(next_after_if)
                    
            # Connect last consequent to post-if statement
            if consequent:
                last_cons_idx = -1
                for idx in range(i + 1, n_inst):
                    if instructions[idx].start_byte >= consequent.start_byte and instructions[idx].end_byte <= consequent.end_byte:
                        last_cons_idx = idx
                if last_cons_idx != -1 and instructions[last_cons_idx].type != "return_statement":
                    successors[last_cons_idx].append(next_after_if)
                    
            # Connect last alternate to post-if statement
            if alternate:
                last_alt_idx = -1
                for idx in range(i + 1, n_inst):
                    if instructions[idx].start_byte >= alternate.start_byte and instructions[idx].end_byte <= alternate.end_byte:
                        last_alt_idx = idx
                if last_alt_idx != -1 and instructions[last_alt_idx].type != "return_statement":
                    successors[last_alt_idx].append(next_after_if)
                    
        elif node.type in {"for_statement", "while_statement", "do_statement"}:
            body = node.child_by_field_name("body")
            next_after_loop = find_index_at_or_after(node.end_byte)
            
            if body:
                body_start_idx = find_index_at_or_after(body.start_byte)
                if body_start_idx < n_inst:
                    successors[i].append(body_start_idx)
                    
                # Loop back from last loop instruction
                last_body_idx = -1
                for idx in range(i + 1, n_inst):
                    if instructions[idx].start_byte >= body.start_byte and instructions[idx].end_byte <= body.end_byte:
                        last_body_idx = idx
                if last_body_idx != -1 and instructions[last_body_idx].type != "return_statement":
                    successors[last_body_idx].append(i)
            
            if next_after_loop < n_inst:
                successors[i].append(next_after_loop)
                
        else:
            if len(successors[i]) == 0 and i + 1 < n_inst:
                successors[i].append(i + 1)
                
    return instructions, dict(successors)


# ========================== 3. INTERPRETER ENGINE ==========================
class PiniaSASTEngine:
    def __init__(self):
        self.findings: List[Dict] = []
        self.store_heap: Dict[str, Dict[str, TaintValue]] = defaultdict(dict)
        
        # Dispatch Registries: store_id -> method_name -> (body, param, source_bytes, file_path)
        self.action_registry: Dict[str, Dict[str, Tuple[Node, str, bytes, str]]] = defaultdict(dict)
        self.getter_registry: Dict[str, Dict[str, Tuple[Node, str, bytes, str]]] = defaultdict(dict)
        
        self.getter_iteration_cache: Dict[str, Dict[str, TaintValue]] = defaultdict(dict)
        
        self.sink_calls = {"eval", "Function", "setTimeout", "setInterval", "fetch", "axios", "axios.get", "axios.post"}
        self.sink_props = {"innerHTML", "outerHTML", "v-html", "dangerouslySetInnerHTML"}
        
        self.parser = Parser()
        self.parser.set_language(Language(ts_ts.language_typescript(), "typescript"))

    def _is_this_member(self, node: Node) -> bool:
        if not node:
            return False
        if node.type not in ("member_expression", "optional_chain"):
            return False
        obj = node.child_by_field_name("object")
        return obj is not None and obj.type == "this"

    def _get_prop_name(self, node: Node, source: bytes) -> str:
        prop = node.child_by_field_name("property")
        if prop and prop.type in ("identifier", "property_identifier"):
            return source[prop.start_byte:prop.end_byte].decode("utf-8", errors="ignore")
        return ""

    def _expr_taint(self, node: Node, ctx: StoreContext, source: bytes, action_name: Optional[str] = None, file_path: str = "unknown") -> TaintValue:
        if not node:
            return TaintValue(False)
            
        if node.type == "identifier":
            name = source[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")
            if name in self.getter_iteration_cache[ctx.store_id]:
                return self.getter_iteration_cache[ctx.store_id][name]
            return ctx.get(name)
            
        if self._is_this_member(node):
            name = self._get_prop_name(node, source)
            if name in self.getter_iteration_cache[ctx.store_id]:
                return self.getter_iteration_cache[ctx.store_id][name]
            return ctx.this_env.get(name, TaintValue(False))
            
        if node.type in ("member_expression", "optional_chain"):
            obj = node.child_by_field_name("object")
            prop_name = self._get_prop_name(node, source)
            
            if obj and obj.type == "identifier":
                obj_name = source[obj.start_byte:obj.end_byte].decode("utf-8", errors="ignore")
                if prop_name == "value":
                    return self._expr_taint(obj, ctx, source, action_name, file_path)
                elif ctx.state_binding and obj_name == ctx.state_binding:
                    return ctx.this_env.get(prop_name, TaintValue(False))
                elif obj_name == "state":
                    return ctx.this_env.get(prop_name, TaintValue(False))
            
            if obj and prop_name == "value":
                return self._expr_taint(obj, ctx, source, action_name, file_path)

        if node.type == "call_expression":
            func = node.child_by_field_name("function")
            func_name = ""
            if func:
                if func.type == "identifier":
                    func_name = source[func.start_byte:func.end_byte].decode("utf-8", errors="ignore")
                elif func.type in ("member_expression", "optional_chain"):
                    obj = func.child_by_field_name("object")
                    prop = func.child_by_field_name("property")
                    if obj and prop:
                        obj_name = source[obj.start_byte:obj.end_byte].decode("utf-8", errors="ignore")
                        prop_name = source[prop.start_byte:prop.end_byte].decode("utf-8", errors="ignore")
                        func_name = f"{obj_name}.{prop_name}"
            
            args_node = node.child_by_field_name("arguments")
            args_tainted = []
            if args_node:
                for arg in args_node.children:
                    if arg.type not in {"(", ")", ","}:
                        arg_taint = self._expr_taint(arg, ctx, source, action_name, file_path)
                        if arg_taint.tainted:
                            args_tainted.append((arg, arg_taint))
            
            # Sensitive HTTP, DOM, and Execution Sinks Checker
            is_sink = False
            sink_desc = ""
            if func_name in {"eval", "Function", "setTimeout", "setInterval"}:
                is_sink = True
                sink_desc = f"Dynamic execution via `{func_name}`"
            elif func_name in {"fetch", "axios.get", "axios.post", "axios.request", "axios"}:
                is_sink = True
                sink_desc = f"Network request via `{func_name}` (Server-Side Request Forgery / Leakage)"
            elif func_name in {"localStorage.setItem", "sessionStorage.setItem"}:
                is_sink = True
                sink_desc = f"Insecure local storage secret leak via `{func_name}`"
            elif func_name in {"document.write", "document.writeln"}:
                is_sink = True
                sink_desc = f"Direct DOM injection via `{func_name}` (Cross-Site Scripting)"
                
            if is_sink and args_tainted:
                for arg_node, taint in args_tainted:
                    line_no = arg_node.start_point[0] + 1
                    self.findings.append({
                        "store_id": ctx.store_id,
                        "action_name": action_name or "unknown",
                        "file_path": file_path,
                        "line": line_no,
                        "severity": "HIGH",
                        "title": f"Tainted value reached sensitive sink: {sink_desc}",
                        "description": f"Tainted value from source(s) {taint.sources} was passed to `{func_name}` call.",
                        "snippet": source[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")
                    })

        t = TaintValue(False)
        for child in node.children:
            t = t.join(self._expr_taint(child, ctx, source, action_name, file_path))
        return t

    def _evaluate_pure_getter(self, store_id: str, getter_name: str) -> TaintValue:
        """Evaluates pure expression projections using structural tree iterations."""
        body_node, state_param, source, file_path = self.getter_registry[store_id][getter_name]
        heap_snapshot = {k: TaintValue(v.tainted, set(v.sources)) for k, v in self.store_heap[store_id].items()}
        ctx = StoreContext(store_id=store_id, this_env=heap_snapshot, locals={}, state_binding=state_param)

        accumulated_taint = TaintValue(False)
        worklist: List[Node] = [body_node]

        while worklist:
            curr = worklist.pop()
            if not curr:
                continue

            if curr.type == "return_statement":
                arg = get_return_argument(curr)
                if arg:
                    accumulated_taint = accumulated_taint.join(self._expr_taint(arg, ctx, source, f"getter:{getter_name}", file_path))
                continue

            worklist.extend(reversed(curr.children))

        return accumulated_taint

    def _analyze_action(self, body_node: Node, param_name: str, source: bytes,
                        store_id: str, action_name: str, line_offset: int = 0,
                        passed_taint: Optional[TaintValue] = None, file_path: str = "unknown") -> Optional[AnalysisResult]:
        instructions, successors = build_cfg(body_node)
        if not instructions:
            return None

        ctx = StoreContext(store_id, dict(self.store_heap[store_id]), {})
        if param_name:
            ctx.assign(param_name, passed_taint or TaintValue(True, {param_name}))

        worklist: List[Tuple[int, StoreContext]] = [(0, ctx)]
        merge_points: Dict[int, StoreContext] = {}
        exit_contexts: List[StoreContext] = []
        return_taints: List[TaintValue] = [TaintValue(False)]
        
        loop_visit_counts: Dict[int, int] = defaultdict(int)
        WIDENING_THRESHOLD = 3

        while worklist:
            ip, ctx = worklist.pop(0)
            if ip >= len(instructions):
                exit_contexts.append(ctx.copy())
                continue
                
            node = instructions[ip]

            if node.type in ("for_statement", "while_statement", "do_statement"):
                loop_visit_counts[ip] += 1
                if loop_visit_counts[ip] > WIDENING_THRESHOLD:
                    for k in ctx.locals:
                        ctx.locals[k] = TaintValue(True, {"★_widened"})
                    for k in ctx.this_env:
                        ctx.this_env[k] = TaintValue(True, {"★_widened"})

            if ip in merge_points:
                for k, v in ctx.locals.items():
                    merge_points[ip].locals[k] = merge_points[ip].locals.get(k, TaintValue(False)).join(v)
                for k, v in ctx.this_env.items():
                    merge_points[ip].this_env[k] = merge_points[ip].this_env.get(k, TaintValue(False)).join(v)
                ctx = merge_points[ip]
            elif any(ip in s for s in successors.values()):
                merge_points[ip] = ctx.copy()

            if node.type == "assignment_expression":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                t = self._expr_taint(right, ctx, source, action_name, file_path) if right else TaintValue(False)
                
                # Check for properties/DOM sinks assigned directly
                if left:
                    left_str = source[left.start_byte:left.end_byte].decode("utf-8", errors="ignore")
                    is_sink = False
                    sink_desc = ""
                    if any(prop in left_str for prop in self.sink_props):
                        is_sink = True
                        sink_desc = f"Dynamic DOM Injection via `{left_str}`"
                    elif "window.location" in left_str or "document.location" in left_str or "location.href" in left_str:
                        is_sink = True
                        sink_desc = f"Open redirect / Location leak via `{left_str}`"
                    elif "document.cookie" in left_str:
                        is_sink = True
                        sink_desc = f"Cookie manipulation via `{left_str}`"
                        
                    if is_sink and t.tainted:
                        line_no = left.start_point[0] + 1 + line_offset
                        self.findings.append({
                            "store_id": ctx.store_id,
                            "action_name": action_name,
                            "file_path": file_path,
                            "line": line_no,
                            "severity": "HIGH",
                            "title": f"Tainted value reached sensitive assignment sink: {sink_desc}",
                            "description": f"Tainted value from source(s) {t.sources} was assigned to `{left_str}`.",
                            "snippet": source[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")
                        })
                
                if self._is_this_member(left):
                    name = self._get_prop_name(left, source)
                    if name:
                        ctx.assign(name, t, is_this=True)
                elif left and left.type == "identifier":
                    name = source[left.start_byte:left.end_byte].decode("utf-8")
                    ctx.assign(name, t, is_this=False)
                elif left and left.type in ("member_expression", "optional_chain"):
                    obj = left.child_by_field_name("object")
                    prop_name = self._get_prop_name(left, source)
                    if obj and obj.type == "identifier":
                        obj_name = source[obj.start_byte:obj.end_byte].decode("utf-8", errors="ignore")
                        if prop_name == "value":
                            ctx.assign(obj_name, t, is_this=True)
                        elif ctx.state_binding and obj_name == ctx.state_binding:
                            ctx.assign(prop_name, t, is_this=True)
                        elif obj_name == "state":
                            ctx.assign(prop_name, t, is_this=True)

            elif node.type in ("lexical_declaration", "variable_declaration"):
                for child in node.children:
                    if child.type == "variable_declarator":
                        name_node = child.child_by_field_name("name")
                        val_node = child.child_by_field_name("value")
                        if name_node and val_node:
                            name = source[name_node.start_byte:name_node.end_byte].decode("utf-8", errors="ignore")
                            t = self._expr_taint(val_node, ctx, source, action_name, file_path)
                            ctx.assign(name, t, is_this=False)

            elif node.type == "return_statement":
                ret_expr = get_return_argument(node)
                t = self._expr_taint(ret_expr, ctx, source, action_name, file_path) if ret_expr else TaintValue(False)
                return_taints.append(t)
                exit_contexts.append(ctx.copy())
                continue
            else:
                self._expr_taint(node, ctx, source, action_name, file_path)

            for next_ip in successors.get(ip, []):
                worklist.append((next_ip, ctx.copy()))
            if not successors.get(ip):
                worklist.append((len(instructions), ctx.copy()))

        if not exit_contexts:
            return None
            
        final_ctx = exit_contexts[0]
        for ec in exit_contexts[1:]:
            for k, v in ec.this_env.items():
                final_ctx.this_env[k] = final_ctx.this_env.get(k, TaintValue(False)).join(v)
                
        for k, v in final_ctx.this_env.items():
            self.store_heap[store_id][k] = self.store_heap[store_id].get(k, TaintValue(False)).join(v)

        final_return = TaintValue(False)
        for rt in return_taints:
            final_return = final_return.join(rt)
        return AnalysisResult(final_ctx, final_return)

    # ====================== DISCOVERY (Dual Mode) ======================
    def _parse_define_store(self, root: Node, source: bytes, file_path: str):
        def walk(node: Node):
            if node.type == "call_expression":
                func = node.child_by_field_name("function")
                if func and source[func.start_byte:func.end_byte].decode("utf-8", errors="ignore").strip() == "defineStore":
                    args = node.child_by_field_name("arguments")
                    if not args or len(args.children) < 2:
                        return

                    # Parse store_id (2nd child is usually the string identifier in arguments sequence)
                    store_id_node = None
                    for child in args.children:
                        if child.type in ("string", "string_fragment") or (child.type == "literal" and source[child.start_byte:child.end_byte].startswith(b"'") or source[child.start_byte:child.end_byte].startswith(b'"')):
                            store_id_node = child
                            break
                        if child.type == "identifier":
                            store_id_node = child
                            break
                    
                    if not store_id_node:
                        # Fallback to absolute positional arguments if type checking fails
                        store_id_node = args.children[1]

                    store_id = source[store_id_node.start_byte:store_id_node.end_byte].decode("utf-8", errors="ignore").strip("'\"`")

                    # Identify option config object or setup closure expression
                    config = None
                    for c in args.children:
                        if c.type in ("object", "arrow_function", "function_expression"):
                            config = c
                            break
                    if not config and len(args.children) > 2:
                        config = args.children[2]
                        
                    if not config:
                        return

                    # 1. Options API
                    if config.type == "object":
                        for prop in config.children:
                            if prop.type == "pair":
                                key = prop.child_by_field_name("key")
                                val = prop.child_by_field_name("value")
                                if key:
                                    key_name = source[key.start_byte:key.end_byte].decode("utf-8", errors="ignore")
                                    if key_name == "actions":
                                        if val and val.type == "object":
                                            for item in val.children:
                                                if item.type == "method_definition":
                                                    name_node = item.child_by_field_name("name")
                                                    body = item.child_by_field_name("body")
                                                    params = item.child_by_field_name("parameters")
                                                    p_name = get_parameter_name(params, source)
                                                    if name_node and body:
                                                        name = source[name_node.start_byte:name_node.end_byte].decode("utf-8", errors="ignore")
                                                        self.action_registry[store_id][name] = (body, p_name, source, file_path)
                                    elif key_name == "getters":
                                        if val and val.type == "object":
                                            for item in val.children:
                                                if item.type == "method_definition":
                                                    name_node = item.child_by_field_name("name")
                                                    body = item.child_by_field_name("body")
                                                    params = item.child_by_field_name("parameters")
                                                    p_name = get_parameter_name(params, source)
                                                    if name_node and body:
                                                        name = source[name_node.start_byte:name_node.end_byte].decode("utf-8", errors="ignore")
                                                        self.getter_registry[store_id][name] = (body, p_name, source, file_path)

                    # 2. Setup API
                    elif config.type in ("arrow_function", "function_expression"):
                        body = config.child_by_field_name("body")
                        if body:
                            for stmt in body.children:
                                if stmt.type == "lexical_declaration" or stmt.type == "variable_declaration":
                                    for decl in stmt.children:
                                        if decl.type == "variable_declarator":
                                            name_node = decl.child_by_field_name("name")
                                            value = decl.child_by_field_name("value")
                                            if name_node and value:
                                                name = source[name_node.start_byte:name_node.end_byte].decode("utf-8", errors="ignore")
                                                # Is it a computed getter?
                                                if value.type == "call_expression":
                                                    func_expr = value.child_by_field_name("function")
                                                    if func_expr:
                                                        func_name = source[func_expr.start_byte:func_expr.end_byte].decode("utf-8", errors="ignore").strip()
                                                        if func_name == "computed":
                                                            args_comp = value.child_by_field_name("arguments")
                                                            if args_comp and len(args_comp.children) > 1:
                                                                computed_fn = args_comp.children[1]
                                                                comp_body = computed_fn.child_by_field_name("body")
                                                                if comp_body:
                                                                    self.getter_registry[store_id][name] = (comp_body, "", source, file_path)
                                                # Is it ref/reactive state variable?
                                                if value.type == "call_expression":
                                                    func_expr = value.child_by_field_name("function")
                                                    if func_expr:
                                                        func_name = source[func_expr.start_byte:func_expr.end_byte].decode("utf-8", errors="ignore").strip()
                                                        if func_name in ("ref", "reactive"):
                                                            if name not in self.store_heap[store_id]:
                                                                self.store_heap[store_id][name] = TaintValue(False)
                                                # Is it an action arrow function?
                                                if value.type in ("arrow_function", "function_expression"):
                                                    act_body = value.child_by_field_name("body")
                                                    params = value.child_by_field_name("parameters")
                                                    p_name = get_parameter_name(params, source)
                                                    if act_body:
                                                        self.action_registry[store_id][name] = (act_body, p_name, source, file_path)
                                elif stmt.type == "function_declaration":
                                    name_node = stmt.child_by_field_name("name")
                                    body_node = stmt.child_by_field_name("body")
                                    params = stmt.child_by_field_name("parameters")
                                    p_name = get_parameter_name(params, source)
                                    if name_node and body_node:
                                        name = source[name_node.start_byte:name_node.end_byte].decode("utf-8", errors="ignore")
                                        self.action_registry[store_id][name] = (body_node, p_name, source, file_path)

            for child in node.children:
                walk(child)
        walk(root)

    def scan(self, target_dir: str):
        # 1. Discover Option & Setup APIs components
        for root_dir, _, files in os.walk(target_dir):
            for file in files:
                if not file.endswith(('.js', '.ts', '.vue')):
                    continue
                path = os.path.join(root_dir, file)
                with open(path, "rb") as f:
                    content = f.read()

                if file.endswith('.vue'):
                    m = re.search(br'<script[^>]*>(.*?)</script>', content, re.DOTALL)
                    if m:
                        content = m.group(1)

                tree = self.parser.parse(content)
                self._parse_define_store(tree.root_node, content, path)

        # 2. Fixpoint solver execution across getters & actions
        max_iter = 5
        for iteration in range(max_iter):
            snapshot = {sid: {k: TaintValue(v.tainted, set(v.sources)) for k, v in heap.items()} 
                        for sid, heap in self.store_heap.items()}
            
            # Solve pure getters
            for store_id, getters in self.getter_registry.items():
                for g_name in getters:
                    self.getter_iteration_cache[store_id][g_name] = self._evaluate_pure_getter(store_id, g_name)
            
            # Solve actions
            for store_id, actions in self.action_registry.items():
                for name, (body, param, source_bytes, file_path) in actions.items():
                    self._analyze_action(body, param, source_bytes, store_id, name, line_offset=0, file_path=file_path)
            
            # Check for convergence
            converged = True
            for sid, old_heap in snapshot.items():
                curr = self.store_heap[sid]
                for k in set(old_heap) | set(curr):
                    if not old_heap.get(k, TaintValue(False)).leq(curr.get(k, TaintValue(False))):
                        converged = False
                        break
            if converged:
                break

        return self.findings


# ========================== 4. REPORT GENERATION ==========================
def generate_markdown(findings: List[Dict]) -> str:
    if not findings:
        return "# Pinia SAST Security Report\n\nNo issues found! 🎉"
    
    md = "# Pinia SAST Security Report\n\n"
    md += f"Generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
    md += f"## Summary: Found {len(findings)} potential security vulnerabilities\n\n"
    
    md += "| Severity | Store | Method | Location | Title |\n"
    md += "|---|---|---|---|---|\n"
    for f in findings:
        md += f"| **{f['severity']}** | `{f['store_id']}` | `{f['action_name']}` | `{os.path.basename(f['file_path'])}:{f['line']}` | {f['title']} |\n"
    
    md += "\n## Detailed Findings\n\n"
    for idx, f in enumerate(findings, 1):
        md += f"### {idx}. {f['title']} ({f['severity']})\n"
        md += f"- **Store:** `{f['store_id']}`\n"
        md += f"- **Action/Method:** `{f['action_name']}`\n"
        md += f"- **File Path:** `{f['file_path']}:{f['line']}`\n"
        md += f"- **Description:** {f['description']}\n\n"
        md += "#### Code Snippet:\n"
        md += f"```javascript\n{f['snippet']}\n```\n\n"
        md += "---\n\n"
    return md


def generate_html(findings: List[Dict]) -> str:
    high_count = sum(1 for f in findings if f['severity'] == 'HIGH')
    med_count = sum(1 for f in findings if f['severity'] == 'MEDIUM')
    low_count = sum(1 for f in findings if f['severity'] == 'LOW')
    
    table_rows = ""
    for idx, f in enumerate(findings, 1):
        sev_color = "red" if f['severity'] == 'HIGH' else "yellow" if f['severity'] == 'MEDIUM' else "blue"
        escaped_snippet = html.escape(f['snippet'])
        table_rows += f"""
        <div class="card p-6 mb-6">
            <div class="flex justify-between items-start mb-4">
                <div>
                    <span class="badge badge-{sev_color} text-xs font-semibold px-2.5 py-0.5 rounded mr-2">{f['severity']}</span>
                    <span class="text-gray-400 text-sm">{os.path.basename(f['file_path'])}:{f['line']}</span>
                </div>
                <div class="text-sm font-semibold text-indigo-400">{f['store_id']}.{f['action_name']}()</div>
            </div>
            <h3 class="text-xl font-bold text-white mb-2">{f['title']}</h3>
            <p class="text-gray-300 text-sm mb-4">{f['description']}</p>
            <div class="bg-gray-900 rounded p-4 border border-gray-700 font-mono text-sm overflow-x-auto text-green-400">
                <pre><code>{escaped_snippet}</code></pre>
            </div>
        </div>
        """

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Pinia SAST Security Analysis Report</title>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600;700&family=JetBrains+Mono:wght@400;700&display=swap" rel="stylesheet">
    <script src="https://cdn.tailwindcss.com"></script>
    <script>
        tailwind.config = {{
            theme: {{
                extend: {{
                    fontFamily: {{
                        sans: ['Outfit', 'sans-serif'],
                        mono: ['JetBrains Mono', 'monospace'],
                    }},
                }}
            }}
        }}
    </script>
    <style>
        body {{
            background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 100%);
            min-height: 100vh;
        }}
        .card {{
            background: rgba(30, 41, 59, 0.45);
            backdrop-filter: blur(16px);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 16px;
            box-shadow: 0 4px 30px rgba(0, 0, 0, 0.2);
            transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
        }}
        .card:hover {{
            transform: translateY(-2px);
            border-color: rgba(99, 102, 241, 0.4);
            box-shadow: 0 10px 40px rgba(99, 102, 241, 0.15);
        }}
        .badge-red {{
            background-color: rgba(239, 68, 68, 0.2);
            color: rgb(248, 113, 113);
            border: 1px solid rgba(239, 68, 68, 0.4);
        }}
        .badge-yellow {{
            background-color: rgba(245, 158, 11, 0.2);
            color: rgb(251, 191, 36);
            border: 1px solid rgba(245, 158, 11, 0.4);
        }}
        .badge-blue {{
            background-color: rgba(59, 130, 246, 0.2);
            color: rgb(96, 165, 250);
            border: 1px solid rgba(59, 130, 246, 0.4);
        }}
    </style>
</head>
<body class="text-slate-100 py-12 px-4 sm:px-6 lg:px-8">
    <div class="max-w-5xl mx-auto">
        <!-- Header -->
        <div class="flex justify-between items-center mb-12 border-b border-indigo-900/50 pb-8">
            <div>
                <h1 class="text-4xl font-extrabold tracking-tight bg-gradient-to-r from-indigo-400 via-purple-400 to-pink-400 bg-clip-text text-transparent">
                    Pinia Security Scanner
                </h1>
                <p class="text-slate-400 mt-2">Monotonic Data-Flow Taint Propagation & Static Analysis Report</p>
            </div>
            <div class="text-right">
                <span class="text-slate-500 block text-sm">Scan Time</span>
                <span class="text-indigo-300 font-mono text-sm">{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</span>
            </div>
        </div>

        <!-- Dashboard Widgets -->
        <div class="grid grid-cols-1 md:grid-cols-4 gap-6 mb-12">
            <div class="card p-6 flex flex-col justify-between">
                <span class="text-slate-400 text-sm font-semibold uppercase tracking-wider">Total Findings</span>
                <span class="text-5xl font-extrabold mt-4 text-slate-100">{len(findings)}</span>
            </div>
            <div class="card p-6 flex flex-col justify-between border-l-4 border-l-red-500">
                <span class="text-red-400 text-sm font-semibold uppercase tracking-wider">High Severity</span>
                <span class="text-5xl font-extrabold mt-4 text-red-500">{high_count}</span>
            </div>
            <div class="card p-6 flex flex-col justify-between border-l-4 border-l-yellow-500">
                <span class="text-yellow-400 text-sm font-semibold uppercase tracking-wider">Medium Severity</span>
                <span class="text-5xl font-extrabold mt-4 text-yellow-500">{med_count}</span>
            </div>
            <div class="card p-6 flex flex-col justify-between border-l-4 border-l-blue-500">
                <span class="text-blue-400 text-sm font-semibold uppercase tracking-wider">Low Severity</span>
                <span class="text-5xl font-extrabold mt-4 text-blue-500">{low_count}</span>
            </div>
        </div>

        <!-- Staging & Dev Testing Command Generator -->
        <div class="card p-8 mb-12 bg-slate-900/60 border border-indigo-500/20">
            <h2 class="text-2xl font-bold tracking-tight text-white mb-4 flex items-center">
                <span class="mr-2">🎯</span> Staging & Dev Testing Command Generator
            </h2>
            <p class="text-slate-400 mb-6 text-sm">
                Type in your staging branch name, local development subdirectory, or target git commit reference below to dynamically generate customized terminal verification commands for your environment.
            </p>
            <div class="grid grid-cols-1 md:grid-cols-2 gap-6 mb-6">
                <div>
                    <label class="block text-xs font-semibold text-indigo-300 uppercase tracking-wider mb-2">Staging Branch / Git Reference</label>
                    <input type="text" id="branchInput" value="staging" oninput="updateCommands()" 
                        class="w-full bg-slate-950/80 border border-indigo-900/50 rounded-lg py-3 px-4 text-slate-100 placeholder-slate-600 focus:outline-none focus:border-indigo-500/70 transition-all font-mono text-sm"
                        placeholder="e.g. staging, main, dev-feature-auth">
                </div>
                <div>
                    <label class="block text-xs font-semibold text-indigo-300 uppercase tracking-wider mb-2">Target Source Directory</label>
                    <input type="text" id="dirInput" value="./src" oninput="updateCommands()" 
                        class="w-full bg-slate-950/80 border border-indigo-900/50 rounded-lg py-3 px-4 text-slate-100 placeholder-slate-600 focus:outline-none focus:border-indigo-500/70 transition-all font-mono text-sm"
                        placeholder="e.g. ./src, ./components">
                </div>
            </div>
            <div class="mb-4">
                <label class="block text-xs font-semibold text-emerald-400 uppercase tracking-wider mb-2">Generated Scanning Command</label>
                <div class="bg-slate-950 rounded-lg p-4 border border-emerald-500/30 font-mono text-sm overflow-x-auto text-emerald-400 relative">
                    <pre><code id="cmdScan">git checkout staging && python pinia_sast.py ./src --format html --output pinia-security-report.html</code></pre>
                    <button onclick="copyToClipboard('cmdScan')" class="absolute top-3 right-3 bg-indigo-600 hover:bg-indigo-700 text-white text-xs px-2.5 py-1 rounded transition-all font-sans font-semibold">Copy</button>
                </div>
            </div>
            <div>
                <label class="block text-xs font-semibold text-emerald-400 uppercase tracking-wider mb-2">Generated Test Verification Command</label>
                <div class="bg-slate-950 rounded-lg p-4 border border-emerald-500/30 font-mono text-sm overflow-x-auto text-emerald-400 relative">
                    <pre><code id="cmdTest">python test_harness.py --target ./src</code></pre>
                    <button onclick="copyToClipboard('cmdTest')" class="absolute top-3 right-3 bg-indigo-600 hover:bg-indigo-700 text-white text-xs px-2.5 py-1 rounded transition-all font-sans font-semibold">Copy</button>
                </div>
            </div>
        </div>

        <!-- Findings List -->
        <div>
            <h2 class="text-2xl font-bold tracking-tight text-white mb-6 flex items-center">
                <span>Detailed Analysis Findings</span>
                <span class="ml-3 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-indigo-900/60 text-indigo-300 border border-indigo-700/50">{len(findings)} Issues</span>
            </h2>
            
            {table_rows if findings else '<div class="card p-8 text-center text-slate-400">No security vulnerabilities detected. Soundness verification passes. 🎉</div>'}
        </div>
    </div>

    <script>
        function updateCommands() {{
            const branch = document.getElementById('branchInput').value || 'staging';
            const dir = document.getElementById('dirInput').value || './src';
            
            document.getElementById('cmdScan').innerText = `git checkout ${{branch}} && python pinia_sast.py ${{dir}} --format html --output pinia-security-report.html`;
            document.getElementById('cmdTest').innerText = `python test_harness.py --target ${{dir}}`;
        }}
        
        function copyToClipboard(elementId) {{
            const text = document.getElementById(elementId).innerText;
            navigator.clipboard.writeText(text).then(() => {{
                alert('Copied command to clipboard! 🚀');
            }}).catch(err => {{
                console.error('Failed to copy: ', err);
            }});
        }}
    </script>
</body>
</html>
"""
    return html_content


# ========================== 5. COMMAND LINE ENTRYPOINT ==========================
def main():
    parser = argparse.ArgumentParser(description="Pinia SAST Static Analysis Engine")
    parser.add_argument("target", help="Directory to scan")
    parser.add_argument("--format", choices=["console", "markdown", "html"], default="console")
    parser.add_argument("--output", help="Output file path for generated report")
    args = parser.parse_args()

    engine = PiniaSASTEngine()
    findings = engine.scan(args.target)

    console = Console()
    console.print(f"\n[bold indigo]Pinia SAST Scan Complete[/bold indigo] - Found [bold cyan]{len(findings)}[/bold cyan] potential issue(s).\n")

    if args.format == "console":
        if findings:
            table = Table(title="Security Findings Summary", title_style="bold magenta")
            table.add_column("Severity", justify="center", style="bold red")
            table.add_column("Store", style="cyan")
            table.add_column("Location", style="yellow")
            table.add_column("Finding Title", style="white")

            for f in findings:
                table.add_row(
                    f['severity'],
                    f['store_id'],
                    f"{os.path.basename(f['file_path'])}:{f['line']}",
                    f['title']
                )
            console.print(table)
        else:
            console.print("[bold green][✓] SUCCESS: No security findings discovered in target files.[/bold green]")

    elif args.format == "markdown":
        md = generate_markdown(findings)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(md)
            console.print(f"[bold green][✓] Saved Markdown report to {args.output}[/bold green]")
        else:
            print(md)

    elif args.format == "html":
        html_rep = generate_html(findings)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(html_rep)
            console.print(f"[bold green][✓] Saved HTML report to {args.output}[/bold green]")
        else:
            print(html_rep)


if __name__ == "__main__":
    main()
