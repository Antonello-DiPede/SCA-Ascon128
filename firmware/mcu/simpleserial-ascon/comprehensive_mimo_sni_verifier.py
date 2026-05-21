from typing import List, Dict
from mimo_sni_verifier import Node, MIMOSNIVerifier

class ComprehensiveMASCONVerifier:
    def __init__(self, max_compromises: int = 1):
        self.max_compromises = max_compromises
    
    def build_chi_layer_graph(self) -> List[Node]:
        return [
            Node('s0_in', 'INPUT', [], line=1),
            Node('s1_in', 'INPUT', [], line=2),
            Node('s2_in', 'INPUT', [], line=3),
            Node('s3_in', 'INPUT', [], line=4),
            Node('s4_in', 'INPUT', [], line=5),
            
            Node('n0', 'NOT', ['s0_in'], line=100),
            Node('n1', 'NOT', ['s1_in'], line=101),
            Node('n2', 'NOT', ['s2_in'], line=102),
            Node('n3', 'NOT', ['s3_in'], line=103),
            Node('n4', 'NOT', ['s4_in'], line=104),
            
            Node('n0_refresh', 'REFRESH', ['n0'], line=110),
            Node('n1_refresh', 'REFRESH', ['n1'], line=111),
            Node('n2_refresh', 'REFRESH', ['n2'], line=112),
            Node('n3_refresh', 'REFRESH', ['n3'], line=113),
            Node('n4_refresh', 'REFRESH', ['n4'], line=114),
            
            Node('s_r0_copy', 'COPY', ['s0_in'], line=120),
            Node('s_r1_copy', 'COPY', ['s1_in'], line=121),
            Node('s_r2_copy', 'COPY', ['s2_in'], line=122),
            Node('s_r3_copy', 'COPY', ['s3_in'], line=123),
            Node('s_r4_copy', 'COPY', ['s4_in'], line=124),
            
            Node('s_r0_refresh', 'REFRESH', ['s_r0_copy'], line=130),
            Node('s_r1_refresh', 'REFRESH', ['s_r1_copy'], line=131),
            Node('s_r2_refresh', 'REFRESH', ['s_r2_copy'], line=132),
            Node('s_r3_refresh', 'REFRESH', ['s_r3_copy'], line=133),
            Node('s_r4_refresh', 'REFRESH', ['s_r4_copy'], line=134),
            
            Node('and_out0', 'AND', ['n1_refresh', 's_r2_refresh'], line=140),
            Node('and_out1', 'AND', ['n2_refresh', 's_r3_refresh'], line=141),
            Node('and_out2', 'AND', ['n3_refresh', 's_r4_refresh'], line=142),
            Node('and_out3', 'AND', ['n4_refresh', 's_r0_refresh'], line=143),
            Node('and_out4', 'AND', ['n0_refresh', 's_r1_refresh'], line=144),
            
            Node('t0', 'XOR', ['s0_in', 'and_out0'], line=150),
            Node('t1', 'XOR', ['s1_in', 'and_out1'], line=151),
            Node('t2', 'XOR', ['s2_in', 'and_out2'], line=152),
            Node('t3', 'XOR', ['s3_in', 'and_out3'], line=153),
            Node('t4', 'XOR', ['s4_in', 'and_out4'], line=154),
        ]
    
    def build_linear_layer_graph(self) -> List[Node]:
        return [
            Node('t0_in', 'INPUT', [], line=160),
            Node('t1_in', 'INPUT', [], line=161),
            Node('t2_in', 'INPUT', [], line=162),
            Node('t3_in', 'INPUT', [], line=163),
            Node('t4_in', 'INPUT', [], line=164),
            
            Node('t0_ror19', 'ROR', ['t0_in'], line=170),
            Node('t0_ror28', 'ROR', ['t0_in'], line=171),
            Node('t0_xor1', 'XOR', ['t0_in', 't0_ror19'], line=172),
            Node('s0_out', 'XOR', ['t0_xor1', 't0_ror28'], line=173),
            
            Node('t1_ror61', 'ROR', ['t1_in'], line=174),
            Node('t1_ror39', 'ROR', ['t1_in'], line=175),
            Node('t1_xor1', 'XOR', ['t1_in', 't1_ror61'], line=176),
            Node('s1_out', 'XOR', ['t1_xor1', 't1_ror39'], line=177),
            
            Node('t2_ror1', 'ROR', ['t2_in'], line=178),
            Node('t2_ror6', 'ROR', ['t2_in'], line=179),
            Node('t2_xor1', 'XOR', ['t2_in', 't2_ror1'], line=180),
            Node('s2_out', 'XOR', ['t2_xor1', 't2_ror6'], line=181),
            
            Node('t3_ror10', 'ROR', ['t3_in'], line=182),
            Node('t3_ror17', 'ROR', ['t3_in'], line=183),
            Node('t3_xor1', 'XOR', ['t3_in', 't3_ror10'], line=184),
            Node('s3_out', 'XOR', ['t3_xor1', 't3_ror17'], line=185),
            
            Node('t4_ror7', 'ROR', ['t4_in'], line=186),
            Node('t4_ror41', 'ROR', ['t4_in'], line=187),
            Node('t4_xor1', 'XOR', ['t4_in', 't4_ror7'], line=188),
            Node('s4_out', 'XOR', ['t4_xor1', 't4_ror41'], line=189),
        ]
    
    def build_full_round_graph(self) -> List[Node]:
        chi_nodes = self.build_chi_layer_graph()
        linear_nodes = self.build_linear_layer_graph()
        
        linear_renamed = [
            Node(n.name + '_full', n.op, 
                 [inp.replace('_in', '') if inp.endswith('_in') else inp 
                  for inp in n.inputs], 
                 n.line)
            for n in linear_nodes
        ]
        
        return chi_nodes + linear_renamed
    
    def build_initialization_graph(self) -> List[Node]:
        return [
            Node('K0', 'INPUT', [], line=10),
            Node('K1', 'INPUT', [], line=11),
            Node('IV', 'PUBLIC', [], line=12),
            Node('N0', 'PUBLIC', [], line=13),
            Node('N1', 'PUBLIC', [], line=14),
            
            Node('s0_init', 'MASK', ['IV'], line=20),
            Node('s1_init', 'COPY', ['K0'], line=21),
            Node('s2_init', 'COPY', ['K1'], line=22),
            Node('s3_init', 'MASK', ['N0'], line=23),
            Node('s4_init', 'MASK', ['N1'], line=24),
            
            Node('s0_post_p12', 'PUBLIC', ['s0_init'], line=30),
            Node('s1_post_p12', 'PUBLIC', ['s1_init'], line=31),
            Node('s2_post_p12', 'PUBLIC', ['s2_init'], line=32),
            Node('s3_post_p12', 'PUBLIC', ['s3_init'], line=33),
            Node('s4_post_p12', 'PUBLIC', ['s4_init'], line=34),
            
            Node('s3_final', 'XOR', ['s3_post_p12', 'K0'], line=40),
            Node('s4_final', 'XOR', ['s4_post_p12', 'K1'], line=41),
        ]
    
    def build_ad_processing_graph(self) -> List[Node]:
        return [
            Node('s_state_in', 'INPUT', [], line=50),
            Node('ad_block', 'PUBLIC', [], line=51),
            Node('s0_xor_ad', 'XOR', ['s_state_in', 'ad_block'], line=60),
            Node('s_state_post_p8', 'PUBLIC', ['s0_xor_ad'], line=70),
        ]
    
    def build_encryption_graph(self) -> List[Node]:
        return [
            Node('s_state_in', 'INPUT', [], line=80),
            Node('plaintext_block', 'PUBLIC', [], line=81),
            Node('s0_xor_pt', 'XOR', ['s_state_in', 'plaintext_block'], line=90),
            Node('ciphertext_out', 'UNMASK', ['s0_xor_pt'], line=100),
            Node('s_state_post_p8', 'PUBLIC', ['s0_xor_pt'], line=110),
        ]
    
    def build_decryption_graph(self) -> List[Node]:
        return [
            Node('s_state_in', 'INPUT', [], line=120),
            Node('ciphertext_block', 'PUBLIC', [], line=121),
            Node('s0_xor_ct', 'XOR', ['s_state_in', 'ciphertext_block'], line=130),
            Node('plaintext_out', 'UNMASK', ['s0_xor_ct'], line=140),
            Node('s_state_post_p8', 'PUBLIC', ['s0_xor_ct'], line=150),
        ]
    
    def build_finalization_graph(self) -> List[Node]:
        return [
            Node('K0', 'INPUT', [], line=200),
            Node('K1', 'INPUT', [], line=201),
            Node('s_state_in', 'INPUT', [], line=202),
            
            Node('s2_xor_k0', 'XOR', ['s_state_in', 'K0'], line=210),
            Node('s3_xor_k1', 'XOR', ['s_state_in', 'K1'], line=211),
            
            Node('s_state_post_p12', 'PUBLIC', ['s2_xor_k0', 's3_xor_k1'], line=220),
            
            Node('s3_xor_k0', 'XOR', ['s_state_post_p12', 'K0'], line=230),
            Node('s4_xor_k1', 'XOR', ['s_state_post_p12', 'K1'], line=231),
            
            Node('tag_out', 'UNMASK', ['s3_xor_k0', 's4_xor_k1'], line=240),
        ]
    
    def verify_component(self, name: str, nodes: List[Node], secrets: List[str]) -> bool:
        print(f"\n{'='*80}")
        print(f"Verifying: {name}")
        print(f"{'='*80}")
        
        verifier = MIMOSNIVerifier(max_compromises=self.max_compromises)
        verifier.load_graph(nodes)
        verifier.mark_secrets(secrets)
        
        if verifier.verify():
            print(f"✓ {name} is MIMO-SNI compliant")
            return True
        else:
            print(f"✗ {name} has violations:")
            print(verifier.report())
            return False
    
    def verify_all_components(self) -> Dict[str, bool]:
        results = {}
        
        results['chi_layer'] = self.verify_component(
            'CHI LAYER (S-box)',
            self.build_chi_layer_graph(),
            ['s0_in', 's1_in', 's2_in', 's3_in', 's4_in']
        )
        
        results['linear_layer'] = self.verify_component(
            'LINEAR LAYER',
            self.build_linear_layer_graph(),
            ['t0_in', 't1_in', 't2_in', 't3_in', 't4_in']
        )
        
        results['full_round'] = self.verify_component(
            'FULL ROUND (chi + linear)',
            self.build_full_round_graph(),
            ['s0_in', 's1_in', 's2_in', 's3_in', 's4_in']
        )
        
        results['initialization'] = self.verify_component(
            'AEAD INITIALIZATION',
            self.build_initialization_graph(),
            ['K0', 'K1']
        )
        
        results['ad_processing'] = self.verify_component(
            'AD PROCESSING',
            self.build_ad_processing_graph(),
            ['s_state_in']
        )
        
        results['encryption'] = self.verify_component(
            'ENCRYPTION',
            self.build_encryption_graph(),
            ['s_state_in']
        )
        
        results['decryption'] = self.verify_component(
            'DECRYPTION',
            self.build_decryption_graph(),
            ['s_state_in']
        )
        
        results['finalization'] = self.verify_component(
            'FINALIZATION',
            self.build_finalization_graph(),
            ['K0', 'K1', 's_state_in']
        )
        
        return results
    
    def print_summary(self, results: Dict[str, bool]) -> bool:
        print(f"\n\n{'='*80}")
        print("COMPREHENSIVE MIMO-SNI VERIFICATION SUMMARY")
        print(f"{'='*80}\n")
        
        all_pass = all(results.values())
        
        for component, passed in sorted(results.items()):
            status = "✓ PASS" if passed else "✗ FAIL"
            print(f"  {component:30s} {status}")
        
        print(f"\n{'='*80}")
        if all_pass:
            print("✓ ALL COMPONENTS ARE MIMO-SNI COMPLIANT")
        else:
            print("✗ SOME COMPONENTS HAVE VIOLATIONS")
        print(f"{'='*80}\n")
        
        return all_pass

if __name__ == '__main__':
    verifier = ComprehensiveMASCONVerifier()
    results = verifier.verify_all_components()
    overall = verifier.print_summary(results)
    exit(0 if overall else 1)
