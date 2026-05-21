from collections import defaultdict, deque
from typing import Dict, List, Set, Tuple

class Node:
    def __init__(self, name: str, op: str, inputs: List[str], line: int = 0):
        self.name = name
        self.op = op
        self.inputs = inputs
        self.line = line
    
    def __repr__(self):
        return f"Node({self.name}, op={self.op}, inputs={self.inputs})"

class MIMOSNIVerifier:
    def __init__(self, max_compromises: int = 1):
        self.max_compromises = max_compromises
        self.graph: Dict[str, Node] = {}
        self.dependents: Dict[str, Set[str]] = defaultdict(set)
        self.violations: List[Dict] = []
        self.secret_vars: Set[str] = set()
    
    def load_graph(self, nodes: List[Node]):
        for node in nodes:
            self.graph[node.name] = node
            for inp in node.inputs:
                self.dependents[inp].add(node.name)
    
    def mark_secrets(self, secret_vars: List[str]):
        self.secret_vars = set(secret_vars)
    
    def compute_dependencies(self, var: str, memo: Dict = None) -> Set[str]:
        if memo is None:
            memo = {}
        if var in memo:
            return memo[var]
        
        if var not in self.graph:
            result = {var}
        else:
            result = set()
            for inp in self.graph[var].inputs:
                result.update(self.compute_dependencies(inp, memo))
        
        memo[var] = result
        return result
    
    def count_secret_dependencies(self, var: str) -> int:
        deps = self.compute_dependencies(var)
        secret_deps = deps & self.secret_vars
        return len(secret_deps)
    
    def verify_sp_nib(self) -> List[Dict]:
        sp_nib_violations = []
        
        for var_name, node in self.graph.items():
            if node.op in ['REFRESH', 'UNMASK', 'MASK']:
                continue
            
            secret_inputs_count = sum(
                1 for inp in node.inputs 
                if self.count_secret_dependencies(inp) > 0
            )
            
            if secret_inputs_count > self.max_compromises + 1:
                sp_nib_violations.append({
                    'type': 'SP_NIB_VIOLATION',
                    'var': var_name,
                    'op': node.op,
                    'line': node.line,
                    'inputs': node.inputs,
                    'secret_inputs_count': secret_inputs_count,
                    'max_allowed': self.max_compromises + 1
                })
        
        return sp_nib_violations
    
    def verify_output_snib(self) -> List[Dict]:
        output_violations = []
        
        for var_name, node in self.graph.items():
            if node.op == 'UNMASK':
                continue
            
            if len(self.dependents[var_name]) > 1:
                dependents_list = list(self.dependents[var_name])
                secret_deps = self.compute_dependencies(var_name) & self.secret_vars
                
                if len(secret_deps) > 0:
                    output_violations.append({
                        'type': 'OUTPUT_SNIB_VIOLATION',
                        'var': var_name,
                        'line': node.line,
                        'reused_in': dependents_list,
                        'secret_dependencies': list(secret_deps),
                        'reason': f"Variable {var_name} depends on {len(secret_deps)} secrets and is reused without refresh"
                    })
        
        return output_violations
    
    def verify_input_snib(self) -> List[Dict]:
        input_violations = []
        
        for var_name, node in self.graph.items():
            if len(node.inputs) < 2:
                continue
            
            for i, inp1 in enumerate(node.inputs):
                for inp2 in node.inputs[i+1:]:
                    deps1 = self.compute_dependencies(inp1) & self.secret_vars
                    deps2 = self.compute_dependencies(inp2) & self.secret_vars
                    
                    common_secrets = deps1 & deps2
                    if len(common_secrets) > self.max_compromises:
                        input_violations.append({
                            'type': 'INPUT_SNIB_VIOLATION',
                            'var': var_name,
                            'op': node.op,
                            'line': node.line,
                            'input1': inp1,
                            'input2': inp2,
                            'common_secrets': list(common_secrets),
                            'reason': f"Inputs {inp1} and {inp2} share {len(common_secrets)} secret dependencies"
                        })
        
        return input_violations
    
    def suggest_refresh_points(self) -> List[Tuple[str, str]]:
        suggestions = []
        
        for violation in self.violations:
            if violation['type'] == 'OUTPUT_SNIB_VIOLATION':
                var = violation['var']
                suggestions.append((var, f"Insert secure_refresh({var}) after line {violation['line']}"))
            
            elif violation['type'] == 'INPUT_SNIB_VIOLATION':
                var = violation['var']
                suggestions.append((var, f"Insert secure_refresh() before using {var} at line {violation['line']}"))
        
        return suggestions
    
    def verify(self) -> bool:
        sp_nib_violations = self.verify_sp_nib()
        output_violations = self.verify_output_snib()
        input_violations = self.verify_input_snib()
        
        self.violations = sp_nib_violations + output_violations + input_violations
        
        return len(self.violations) == 0
    
    def report(self) -> str:
        report = "=" * 80 + "\n"
        report += "MIMO-SNI VERIFICATION REPORT\n"
        report += "=" * 80 + "\n\n"
        
        if self.verify():
            report += "[+] NO VIOLATIONS - Circuit is MIMO-SNI compliant!\n"
            return report
        
        report += f"[-] {len(self.violations)} violations detected\n\n"
        
        for i, violation in enumerate(self.violations, 1):
            report += f"[{i}] {violation['type']} at line {violation.get('line', '?')}\n"
            report += f"    Variable: {violation.get('var', '?')}\n"
            
            if 'op' in violation:
                report += f"    Operation: {violation['op']}\n"
            
            if 'reason' in violation:
                report += f"    Reason: {violation['reason']}\n"
            
            if 'secret_inputs_count' in violation:
                report += f"    Secret inputs: {violation['secret_inputs_count']} (max allowed: {violation['max_allowed']})\n"
            
            if 'common_secrets' in violation:
                report += f"    Common secrets: {', '.join(violation['common_secrets'])}\n"
            
            if 'reused_in' in violation:
                report += f"    Reused in: {', '.join(violation['reused_in'])}\n"
            
            report += "\n"
        
        report += "\nSuggested fixes:\n"
        for var, suggestion in self.suggest_refresh_points():
            report += f"  - {suggestion}\n"
        
        return report

