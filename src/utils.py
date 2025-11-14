"""
Funções utilitárias para o LogGuardian
"""

import os
import re
import yaml
import logging
from datetime import datetime
from typing import Dict, Any, List, Optional
from pathlib import Path
from dotenv import load_dotenv
from cryptography.fernet import Fernet

# Carrega variáveis de ambiente
load_dotenv()

# Configuração de logging
logging.basicConfig(
    level=getattr(logging, os.getenv("LOG_LEVEL", "INFO")),
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def load_config(config_path: str = "config.yaml") -> Dict[str, Any]:
    """
    Carrega configurações do arquivo YAML
    
    Args:
        config_path: Caminho para o arquivo de configuração
        
    Returns:
        Dicionário com as configurações
    """
    try:
        with open(config_path, 'r', encoding='utf-8') as f:
            config = yaml.safe_load(f)
        logger.info(f"Configurações carregadas de {config_path}")
        return config
    except FileNotFoundError:
        logger.error(f"Arquivo de configuração {config_path} não encontrado")
        return {}
    except yaml.YAMLError as e:
        logger.error(f"Erro ao parsear YAML: {e}")
        return {}


def sanitize_input(text: str, max_length: int = 10000) -> str:
    """
    Sanitiza entrada de texto removendo caracteres potencialmente perigosos
    
    Args:
        text: Texto a ser sanitizado
        max_length: Comprimento máximo permitido
        
    Returns:
        Texto sanitizado
    """
    if not text:
        return ""
    
    # Limita o tamanho
    text = text[:max_length]
    
    # Remove caracteres de controle exceto quebras de linha
    text = re.sub(r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', '', text)
    
    # Remove possíveis injeções de comando
    dangerous_patterns = [
        r'[;&|`$()]',  # Caracteres de shell
        r'<script',    # XSS
        r'javascript:',
        r'on\w+\s*=',  # Event handlers
    ]
    
    for pattern in dangerous_patterns:
        text = re.sub(pattern, '', text, flags=re.IGNORECASE)
    
    return text.strip()


def validate_file_size(file_path: str, max_size_mb: Optional[int] = None) -> bool:
    """
    Valida o tamanho de um arquivo
    
    Args:
        file_path: Caminho do arquivo
        max_size_mb: Tamanho máximo em MB
        
    Returns:
        True se o arquivo é válido, False caso contrário
    """
    if max_size_mb is None:
        max_size_mb = int(os.getenv("MAX_LOG_SIZE_MB", "50"))
    
    try:
        file_size = os.path.getsize(file_path) / (1024 * 1024)  # Converte para MB
        
        if file_size > max_size_mb:
            logger.warning(f"Arquivo {file_path} excede o tamanho máximo: {file_size:.2f}MB > {max_size_mb}MB")
            return False
        
        return True
    except OSError as e:
        logger.error(f"Erro ao verificar tamanho do arquivo: {e}")
        return False


def parse_log_line(line: str, timestamp_formats: List[str]) -> Optional[Dict[str, Any]]:
    """
    Faz parse de uma linha de log
    
    Args:
        line: Linha do log
        timestamp_formats: Lista de formatos de timestamp para tentar
        
    Returns:
        Dicionário com informações extraídas ou None
    """
    if not line or not line.strip():
        return None
    
    log_entry = {
        'raw': line.strip(),
        'timestamp': None,
        'level': None,
        'message': line.strip()
    }
    
    # Tenta extrair timestamp
    for fmt in timestamp_formats:
        try:
            # Procura por padrão de data/hora no início da linha
            timestamp_pattern = r'^\d{4}-\d{2}-\d{2}[\sT]\d{2}:\d{2}:\d{2}'
            match = re.search(timestamp_pattern, line)
            
            if match:
                timestamp_str = match.group(0)
                log_entry['timestamp'] = datetime.strptime(timestamp_str, fmt.split('.')[0])
                break
        except ValueError:
            continue
    
    # Tenta extrair nível de severidade
    severity_pattern = r'\[(DEBUG|INFO|WARNING|ERROR|CRITICAL|ALERT)\]'
    match = re.search(severity_pattern, line, re.IGNORECASE)
    
    if match:
        log_entry['level'] = match.group(1).upper()
        # Remove o nível da mensagem
        log_entry['message'] = re.sub(severity_pattern, '', line).strip()
    
    return log_entry


def get_encryption_key() -> bytes:
    """
    Obtém a chave de criptografia das variáveis de ambiente
    
    Returns:
        Chave de criptografia
    """
    key = os.getenv("ENCRYPTION_KEY")
    
    if not key:
        logger.warning("ENCRYPTION_KEY não definida, gerando uma nova")
        key = Fernet.generate_key().decode()
        logger.info(f"Nova chave gerada. Adicione ao .env: ENCRYPTION_KEY={key}")
    
    return key.encode() if isinstance(key, str) else key


def encrypt_data(data: str) -> str:
    """
    Criptografa dados sensíveis
    
    Args:
        data: Dados a serem criptografados
        
    Returns:
        Dados criptografados em base64
    """
    try:
        key = get_encryption_key()
        fernet = Fernet(key)
        encrypted = fernet.encrypt(data.encode())
        return encrypted.decode()
    except Exception as e:
        logger.error(f"Erro ao criptografar dados: {e}")
        return ""


def decrypt_data(encrypted_data: str) -> str:
    """
    Descriptografa dados
    
    Args:
        encrypted_data: Dados criptografados em base64
        
    Returns:
        Dados descriptografados
    """
    try:
        key = get_encryption_key()
        fernet = Fernet(key)
        decrypted = fernet.decrypt(encrypted_data.encode())
        return decrypted.decode()
    except Exception as e:
        logger.error(f"Erro ao descriptografar dados: {e}")
        return ""


def create_directories():
    """
    Cria estrutura de diretórios necessária
    """
    directories = [
        'data/processed',
        'data/uploads',
        'models/local_model',
        'models/cache',
        'logs'
    ]
    
    for directory in directories:
        Path(directory).mkdir(parents=True, exist_ok=True)
        
        # Cria arquivo .gitkeep se não existir
        gitkeep_path = Path(directory) / '.gitkeep'
        if not gitkeep_path.exists():
            gitkeep_path.touch()
    
    logger.info("Estrutura de diretórios criada")


def format_risk_level(risk_level: str) -> str:
    """
    Formata o nível de risco para exibição
    
    Args:
        risk_level: Nível de risco (BAIXO, MEDIO, ALTO)
        
    Returns:
        Nível formatado
    """
    risk_map = {
        'BAIXO': 'Baixo',
        'MEDIO': 'Médio',
        'ALTO': 'Alto',
        'LOW': 'Baixo',
        'MEDIUM': 'Médio',
        'HIGH': 'Alto'
    }
    
    return risk_map.get(risk_level.upper(), risk_level)


def get_risk_color(risk_level: str) -> str:
    """
    Retorna a cor associada ao nível de risco
    
    Args:
        risk_level: Nível de risco
        
    Returns:
        Código de cor hexadecimal
    """
    color_map = {
        'BAIXO': '#00CC00',
        'MEDIO': '#FFA500',
        'ALTO': '#FF4B4B',
        'LOW': '#00CC00',
        'MEDIUM': '#FFA500',
        'HIGH': '#FF4B4B'
    }
    
    return color_map.get(risk_level.upper(), '#808080')


class RateLimiter:
    """
    Implementa rate limiting simples baseado em janela de tempo
    """
    
    def __init__(self, max_requests: int, window_seconds: int):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.requests: Dict[str, List[datetime]] = {}
    
    def is_allowed(self, identifier: str) -> bool:
        """
        Verifica se uma requisição é permitida
        
        Args:
            identifier: Identificador único (ex: IP, user_id)
            
        Returns:
            True se permitido, False caso contrário
        """
        now = datetime.now()
        
        if identifier not in self.requests:
            self.requests[identifier] = []
        
        # Remove requisições antigas
        self.requests[identifier] = [
            req_time for req_time in self.requests[identifier]
            if (now - req_time).total_seconds() < self.window_seconds
        ]
        
        # Verifica limite
        if len(self.requests[identifier]) >= self.max_requests:
            return False
        
        # Adiciona nova requisição
        self.requests[identifier].append(now)
        return True


if __name__ == "__main__":
    # Testes básicos
    create_directories()
    print("Diretórios criados com sucesso")
    
    config = load_config()
    print(f"Configuração carregada: {len(config)} seções")
    
    # Teste de sanitização
    dangerous_input = "SELECT * FROM users; DROP TABLE users;--"
    safe_input = sanitize_input(dangerous_input)
    print(f"Input sanitizado: {safe_input}")