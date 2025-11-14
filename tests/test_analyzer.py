"""
Testes para o módulo analyzer
"""

import pytest
import sys
from pathlib import Path
import tempfile
import os

# Adiciona o diretório src ao path
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from analyzer import LogAnalyzer
from utils import create_directories


class TestLogAnalyzer:
    """Testes para a classe LogAnalyzer"""
    
    @pytest.fixture
    def analyzer(self):
        """Fixture que cria uma instância do analisador"""
        create_directories()
        return LogAnalyzer()
    
    @pytest.fixture
    def sample_log_file(self):
        """Fixture que cria um arquivo de log temporário"""
        content = """2025-01-15 10:00:00 [INFO] Sistema iniciado
2025-01-15 10:01:00 [WARNING] Tentativa de acesso negada
2025-01-15 10:02:00 [CRITICAL] Ataque detectado
"""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
            f.write(content)
            temp_path = f.name
        
        yield temp_path
        
        # Cleanup
        if os.path.exists(temp_path):
            os.remove(temp_path)
    
    def test_analyzer_initialization(self, analyzer):
        """Testa inicialização do analisador"""
        assert analyzer is not None
        assert analyzer.classifier is not None
        assert analyzer.db is not None
        assert analyzer.session_id is not None
    
    def test_read_log_file(self, analyzer, sample_log_file):
        """Testa leitura de arquivo de log"""
        lines = analyzer.read_log_file(sample_log_file)
        
        assert len(lines) == 3
        assert "Sistema iniciado" in lines[0]
    
    def test_read_nonexistent_file(self, analyzer):
        """Testa leitura de arquivo inexistente"""
        with pytest.raises(FileNotFoundError):
            analyzer.read_log_file("arquivo_inexistente.txt")
    
    def test_analyze_log_line(self, analyzer):
        """Testa análise de uma linha de log"""
        log_line = "2025-01-15 10:00:00 [ERROR] Falha de autenticacao"
        
        result = analyzer.analyze_log_line(log_line, 1)
        
        assert result is not None
        assert 'risk_level' in result
        assert 'confidence' in result
        assert result['risk_level'] in ['BAIXO', 'MEDIO', 'ALTO']
    
    def test_analyze_empty_line(self, analyzer):
        """Testa análise de linha vazia"""
        result = analyzer.analyze_log_line("", 1)
        assert result is None
    
    def test_analyze_file(self, analyzer, sample_log_file):
        """Testa análise completa de arquivo"""
        results = analyzer.analyze_file(sample_log_file, save_to_db=False)
        
        assert 'statistics' in results
        assert 'results' in results
        assert results['statistics']['total'] > 0
    
    def test_get_high_risk_logs(self, analyzer):
        """Testa filtragem de logs de alto risco"""
        mock_results = {
            'results': [
                {'risk_level': 'ALTO', 'log_message': 'Test 1'},
                {'risk_level': 'BAIXO', 'log_message': 'Test 2'},
                {'risk_level': 'ALTO', 'log_message': 'Test 3'},
            ]
        }
        
        high_risk = analyzer.get_high_risk_logs(mock_results)
        
        assert len(high_risk) == 2
        assert all(log['risk_level'] == 'ALTO' for log in high_risk)
    
    def test_generate_summary(self, analyzer):
        """Testa geração de resumo"""
        mock_results = {
            'source_file': 'test.txt',
            'timestamp': '2025-01-15T10:00:00',
            'session_id': 'test-123',
            'statistics': {
                'total': 10,
                'high_risk': 2,
                'medium_risk': 3,
                'low_risk': 5
            },
            'results': [
                {'line_number': 1, 'risk_level': 'ALTO', 'log_message': 'Test high', 'confidence': 0.9}
            ]
        }
        
        summary = analyzer.generate_summary(mock_results)
        
        assert 'RESUMO DA ANÁLISE' in summary
        assert 'test.txt' in summary
        assert 'Total de logs analisados: 10' in summary


if __name__ == "__main__":
    pytest.main([__file__, "-v"])