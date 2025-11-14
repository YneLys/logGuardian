"""
Analisador principal de logs
"""

import os
import logging
import argparse
import json
from typing import List, Dict, Any, Optional
from datetime import datetime
from pathlib import Path
import uuid

from tqdm import tqdm

from utils import (
    load_config, 
    sanitize_input, 
    validate_file_size, 
    parse_log_line,
    create_directories
)
from classifier import ClassifierFactory
from database import DatabaseManager

logger = logging.getLogger(__name__)


class LogAnalyzer:
    """
    Analisador de logs com classificação de risco
    """
    
    def __init__(self, config_path: str = "config.yaml"):
        """
        Inicializa o analisador
        
        Args:
            config_path: Caminho para o arquivo de configuração
        """
        self.config = load_config(config_path)
        self.classifier = ClassifierFactory.create_classifier(self.config)
        self.db = DatabaseManager()
        self.session_id = str(uuid.uuid4())
        
        logger.info(f"LogAnalyzer inicializado. Sessão: {self.session_id}")
    
    def read_log_file(self, file_path: str) -> List[str]:
        """
        Lê um arquivo de log
        
        Args:
            file_path: Caminho do arquivo
            
        Returns:
            Lista de linhas do log
        """
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"Arquivo não encontrado: {file_path}")
        
        if not validate_file_size(file_path):
            raise ValueError(f"Arquivo excede o tamanho máximo permitido")
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
            
            logger.info(f"Arquivo lido: {file_path} ({len(lines)} linhas)")
            return lines
            
        except Exception as e:
            logger.error(f"Erro ao ler arquivo: {e}")
            raise
    
    def analyze_log_line(self, log_line: str, line_number: int = 0) -> Optional[Dict[str, Any]]:
        """
        Analisa uma única linha de log
        
        Args:
            log_line: Linha do log
            line_number: Número da linha (para referência)
            
        Returns:
            Dicionário com análise ou None se linha inválida
        """
        # Sanitiza entrada
        sanitized = sanitize_input(log_line)
        
        if not sanitized or len(sanitized) < 10:
            return None
        
        # Parse da linha
        timestamp_formats = self.config.get('log_parsing', {}).get('timestamp_formats', [])
        parsed = parse_log_line(sanitized, timestamp_formats)
        
        if not parsed:
            return None
        
        # Classifica risco
        try:
            classification = self.classifier.classify(parsed['message'])
            
            result = {
                'line_number': line_number,
                'log_message': parsed['message'],
                'raw_log': parsed['raw'],
                'timestamp': parsed.get('timestamp'),
                'log_level': parsed.get('level'),
                'risk_level': classification['risk_level'],
                'confidence': classification['confidence'],
                'method': classification['method'],
                'details': classification.get('details', {})
            }
            
            return result
            
        except Exception as e:
            logger.error(f"Erro ao classificar log na linha {line_number}: {e}")
            return None
    
    def analyze_file(
        self,
        file_path: str,
        save_to_db: bool = True,
        progress_callback: Optional[callable] = None
    ) -> Dict[str, Any]:
        """
        Analisa um arquivo de log completo
        
        Args:
            file_path: Caminho do arquivo
            save_to_db: Se deve salvar resultados no banco
            progress_callback: Função de callback para progresso
            
        Returns:
            Dicionário com resultados da análise
        """
        logger.info(f"Iniciando análise do arquivo: {file_path}")
        
        # Cria sessão no banco
        if save_to_db:
            session_data = {
                'session_id': self.session_id,
                'source_file': file_path
            }
            self.db.create_session(session_data)
        
        # Lê arquivo
        lines = self.read_log_file(file_path)
        
        # Limita número de logs se configurado
        max_logs = int(os.getenv('MAX_LOGS_PER_ANALYSIS', '10000'))
        if len(lines) > max_logs:
            logger.warning(f"Arquivo possui {len(lines)} linhas. Limitando a {max_logs}")
            lines = lines[:max_logs]
        
        # Analisa cada linha
        results = []
        stats = {
            'total': 0,
            'high_risk': 0,
            'medium_risk': 0,
            'low_risk': 0,
            'errors': 0
        }
        
        for i, line in enumerate(tqdm(lines, desc="Analisando logs", disable=progress_callback is not None)):
            try:
                analysis = self.analyze_log_line(line, i + 1)
                
                if analysis:
                    results.append(analysis)
                    stats['total'] += 1
                    
                    # Contabiliza por nível de risco
                    risk = analysis['risk_level']
                    if risk == 'ALTO':
                        stats['high_risk'] += 1
                    elif risk == 'MEDIO':
                        stats['medium_risk'] += 1
                    else:
                        stats['low_risk'] += 1
                    
                    # Salva no banco
                    if save_to_db:
                        self.db.save_analysis({
                            'log_message': analysis['log_message'],
                            'risk_level': analysis['risk_level'],
                            'confidence': analysis['confidence'],
                            'method': analysis['method'],
                            'details': analysis['details'],
                            'log_timestamp': analysis.get('timestamp'),
                            'log_level': analysis.get('log_level'),
                            'source_file': file_path
                        })
                
                # Callback de progresso
                if progress_callback:
                    progress_callback(i + 1, len(lines))
                    
            except Exception as e:
                logger.error(f"Erro ao processar linha {i + 1}: {e}")
                stats['errors'] += 1
        
        # Atualiza sessão
        if save_to_db:
            self.db.update_session(self.session_id, {
                'end_time': datetime.now(),
                'total_logs': stats['total'],
                'high_risk_count': stats['high_risk'],
                'medium_risk_count': stats['medium_risk'],
                'low_risk_count': stats['low_risk'],
                'status': 'completed'
            })
        
        logger.info(f"Análise concluída. Total: {stats['total']}, "
                   f"Alto: {stats['high_risk']}, "
                   f"Médio: {stats['medium_risk']}, "
                   f"Baixo: {stats['low_risk']}")
        
        return {
            'session_id': self.session_id,
            'source_file': file_path,
            'timestamp': datetime.now().isoformat(),
            'statistics': stats,
            'results': results
        }
    
    def export_results(self, results: Dict[str, Any], output_path: str) -> None:
        """
        Exporta resultados para arquivo JSON
        
        Args:
            results: Resultados da análise
            output_path: Caminho do arquivo de saída
        """
        try:
            # Converte datetime para string
            for result in results.get('results', []):
                if result.get('timestamp'):
                    result['timestamp'] = result['timestamp'].isoformat()
            
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(results, f, indent=2, ensure_ascii=False)
            
            logger.info(f"Resultados exportados para: {output_path}")
            
        except Exception as e:
            logger.error(f"Erro ao exportar resultados: {e}")
            raise
    
    def get_high_risk_logs(self, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Filtra logs de alto risco
        
        Args:
            results: Resultados da análise
            
        Returns:
            Lista de logs de alto risco
        """
        return [
            log for log in results.get('results', [])
            if log.get('risk_level') == 'ALTO'
        ]
    
    def generate_summary(self, results: Dict[str, Any]) -> str:
        """
        Gera um resumo textual da análise
        
        Args:
            results: Resultados da análise
            
        Returns:
            Resumo em texto
        """
        stats = results.get('statistics', {})
        total = stats.get('total', 0)
        high = stats.get('high_risk', 0)
        medium = stats.get('medium_risk', 0)
        low = stats.get('low_risk', 0)
        
        summary = f"""
RESUMO DA ANÁLISE DE LOGS
========================

Arquivo: {results.get('source_file', 'N/A')}
Data: {results.get('timestamp', 'N/A')}
Sessão: {results.get('session_id', 'N/A')}

ESTATÍSTICAS
------------
Total de logs analisados: {total}
Logs de alto risco: {high} ({(high/total*100):.1f}%)
Logs de risco médio: {medium} ({(medium/total*100):.1f}%)
Logs de baixo risco: {low} ({(low/total*100):.1f}%)

LOGS DE ALTO RISCO
------------------
"""
        
        high_risk_logs = self.get_high_risk_logs(results)
        
        if high_risk_logs:
            for i, log in enumerate(high_risk_logs[:10], 1):
                summary += f"\n{i}. [{log.get('line_number')}] {log.get('log_message', '')[:100]}"
                summary += f"\n   Confiança: {log.get('confidence', 0):.2f}"
        else:
            summary += "\nNenhum log de alto risco identificado."
        
        if len(high_risk_logs) > 10:
            summary += f"\n\n... e mais {len(high_risk_logs) - 10} logs de alto risco."
        
        return summary


def main():
    """
    Função principal para uso via linha de comando
    """
    parser = argparse.ArgumentParser(description='LogGuardian - Análise Inteligente de Logs')
    parser.add_argument('--input', '-i', required=True, help='Arquivo de log de entrada')
    parser.add_argument('--output', '-o', help='Arquivo de saída (JSON)')
    parser.add_argument('--config', '-c', default='config.yaml', help='Arquivo de configuração')
    parser.add_argument('--no-db', action='store_true', help='Não salvar no banco de dados')
    parser.add_argument('--summary', action='store_true', help='Exibir resumo')
    
    args = parser.parse_args()
    
    # Cria diretórios necessários
    create_directories()
    
    # Inicializa analisador
    analyzer = LogAnalyzer(args.config)
    
    # Analisa arquivo
    results = analyzer.analyze_file(
        args.input,
        save_to_db=not args.no_db
    )
    
    # Exporta resultados
    if args.output:
        analyzer.export_results(results, args.output)
    
    # Exibe resumo
    if args.summary:
        print(analyzer.generate_summary(results))
    
    print(f"\nAnálise concluída com sucesso!")
    print(f"Total de logs: {results['statistics']['total']}")
    print(f"Alto risco: {results['statistics']['high_risk']}")
    print(f"Médio risco: {results['statistics']['medium_risk']}")
    print(f"Baixo risco: {results['statistics']['low_risk']}")


if __name__ == "__main__":
    main()