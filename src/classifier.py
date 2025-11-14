"""
Classificador de risco usando IA
"""

import os
import logging
import re
from typing import Dict, Any, Optional
from abc import ABC, abstractmethod

from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)


class BaseClassifier(ABC):
    """Classe base para classificadores"""
    
    @abstractmethod
    def classify(self, log_message: str) -> Dict[str, Any]:
        """
        Classifica um log
        
        Args:
            log_message: Mensagem de log a ser classificada
            
        Returns:
            Dicionário com classificação e confiança
        """
        pass


class KeywordClassifier(BaseClassifier):
    """
    Classificador baseado em palavras-chave (fallback)
    """
    
    def __init__(self, config: Dict[str, Any]):
        self.keywords = config.get('classification', {}).get('keywords', {})
        self.thresholds = config.get('classification', {}).get('thresholds', {})
    
    def classify(self, log_message: str) -> Dict[str, Any]:
        """
        Classifica baseado em palavras-chave
        """
        log_lower = log_message.lower()
        
        # Conta matches de cada categoria
        high_matches = sum(1 for keyword in self.keywords.get('high_risk', []) 
                          if keyword.lower() in log_lower)
        medium_matches = sum(1 for keyword in self.keywords.get('medium_risk', []) 
                            if keyword.lower() in log_lower)
        low_matches = sum(1 for keyword in self.keywords.get('low_risk', []) 
                         if keyword.lower() in log_lower)
        
        # Determina classificação
        if high_matches > 0:
            risk_level = 'ALTO'
            confidence = min(0.6 + (high_matches * 0.1), 0.95)
        elif medium_matches > 0:
            risk_level = 'MEDIO'
            confidence = min(0.5 + (medium_matches * 0.1), 0.85)
        elif low_matches > 0:
            risk_level = 'BAIXO'
            confidence = min(0.4 + (low_matches * 0.1), 0.75)
        else:
            # Análise de severidade do log
            if any(word in log_lower for word in ['critical', 'error', 'failed', 'denied']):
                risk_level = 'MEDIO'
                confidence = 0.5
            else:
                risk_level = 'BAIXO'
                confidence = 0.4
        
        return {
            'risk_level': risk_level,
            'confidence': confidence,
            'method': 'keyword',
            'details': {
                'high_matches': high_matches,
                'medium_matches': medium_matches,
                'low_matches': low_matches
            }
        }


class OpenAIClassifier(BaseClassifier):
    """
    Classificador usando OpenAI API
    """
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config.get('openai', {})
        self.api_key = os.getenv('OPENAI_API_KEY')
        self.client = None
        
        if not self.api_key or self.api_key == 'sk-your-api-key-here':
            logger.warning("OpenAI API key não configurada corretamente")
            return
        
        try:
            from openai import OpenAI
            self.client = OpenAI(api_key=self.api_key)
            logger.info("OpenAI client inicializado com sucesso")
        except ImportError:
            logger.error("Pacote openai não instalado. Execute: pip install openai")
        except Exception as e:
            logger.error(f"Erro ao inicializar OpenAI client: {e}")
    
    def classify(self, log_message: str) -> Dict[str, Any]:
        """
        Classifica usando GPT
        """
        if not self.client:
            logger.warning("OpenAI client não disponível, usando classificador de fallback")
            return self._fallback_classify(log_message)
        
        try:
            response = self.client.chat.completions.create(
                model=self.config.get('model', 'gpt-3.5-turbo'),
                messages=[
                    {
                        "role": "system",
                        "content": self.config.get('system_prompt', '')
                    },
                    {
                        "role": "user",
                        "content": f"Classifique este log: {log_message}"
                    }
                ],
                temperature=self.config.get('temperature', 0.3),
                max_tokens=self.config.get('max_tokens', 150)
            )
            
            classification = response.choices[0].message.content.strip().upper()
            
            # Extrai apenas BAIXO, MEDIO ou ALTO
            if 'ALTO' in classification or 'HIGH' in classification:
                risk_level = 'ALTO'
            elif 'MEDIO' in classification or 'MÉDIO' in classification or 'MEDIUM' in classification:
                risk_level = 'MEDIO'
            else:
                risk_level = 'BAIXO'
            
            return {
                'risk_level': risk_level,
                'confidence': 0.85,
                'method': 'openai',
                'details': {
                    'model': self.config.get('model'),
                    'raw_response': classification
                }
            }
            
        except Exception as e:
            logger.error(f"Erro ao classificar com OpenAI: {e}")
            return self._fallback_classify(log_message)
    
    def _fallback_classify(self, log_message: str) -> Dict[str, Any]:
        """Classificação de fallback simples"""
        log_lower = log_message.lower()
        
        high_risk_keywords = ['attack', 'breach', 'unauthorized', 'malware', 'exploit']
        medium_risk_keywords = ['failed', 'denied', 'warning', 'suspicious']
        
        if any(keyword in log_lower for keyword in high_risk_keywords):
            return {'risk_level': 'ALTO', 'confidence': 0.6, 'method': 'fallback'}
        elif any(keyword in log_lower for keyword in medium_risk_keywords):
            return {'risk_level': 'MEDIO', 'confidence': 0.5, 'method': 'fallback'}
        else:
            return {'risk_level': 'BAIXO', 'confidence': 0.4, 'method': 'fallback'}


class LocalModelClassifier(BaseClassifier):
    """
    Classificador usando modelo local (HuggingFace)
    """
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config.get('local_model', {})
        self.classifier = None
        
        try:
            from transformers import pipeline
            
            model_name = self.config.get('model_name', 'distilbert-base-uncased')
            cache_dir = self.config.get('cache_dir', './models/cache')
            device = self.config.get('device', 'cpu')
            
            logger.info(f"Carregando modelo local: {model_name}")
            
            # Usa zero-shot classification
            self.classifier = pipeline(
                "zero-shot-classification",
                model=model_name,
                cache_dir=cache_dir,
                device=device
            )
            
            logger.info("Modelo local carregado com sucesso")
            
        except ImportError:
            logger.error("Transformers não instalado. Execute: pip install transformers torch")
        except Exception as e:
            logger.error(f"Erro ao carregar modelo local: {e}")
    
    def classify(self, log_message: str) -> Dict[str, Any]:
        """
        Classifica usando modelo local
        """
        if not self.classifier:
            logger.warning("Modelo local não disponível, usando fallback")
            return self._fallback_classify(log_message)
        
        try:
            candidate_labels = ["baixo risco", "risco médio", "alto risco"]
            
            result = self.classifier(
                log_message,
                candidate_labels=candidate_labels
            )
            
            # Mapeia resultado
            label_map = {
                "baixo risco": "BAIXO",
                "risco médio": "MEDIO",
                "alto risco": "ALTO"
            }
            
            predicted_label = result['labels'][0]
            confidence = result['scores'][0]
            
            return {
                'risk_level': label_map.get(predicted_label, 'BAIXO'),
                'confidence': confidence,
                'method': 'local_model',
                'details': {
                    'all_scores': dict(zip(result['labels'], result['scores']))
                }
            }
            
        except Exception as e:
            logger.error(f"Erro ao classificar com modelo local: {e}")
            return self._fallback_classify(log_message)
    
    def _fallback_classify(self, log_message: str) -> Dict[str, Any]:
        """Classificação de fallback simples"""
        log_lower = log_message.lower()
        
        high_risk_keywords = ['attack', 'breach', 'unauthorized', 'malware', 'exploit']
        medium_risk_keywords = ['failed', 'denied', 'warning', 'suspicious']
        
        if any(keyword in log_lower for keyword in high_risk_keywords):
            return {'risk_level': 'ALTO', 'confidence': 0.6, 'method': 'fallback'}
        elif any(keyword in log_lower for keyword in medium_risk_keywords):
            return {'risk_level': 'MEDIO', 'confidence': 0.5, 'method': 'fallback'}
        else:
            return {'risk_level': 'BAIXO', 'confidence': 0.4, 'method': 'fallback'}


class ClassifierFactory:
    """
    Factory para criar o classificador apropriado
    """
    
    @staticmethod
    def create_classifier(config: Dict[str, Any], model_type: Optional[str] = None) -> BaseClassifier:
        """
        Cria um classificador baseado na configuração
        
        Args:
            config: Configuração do sistema
            model_type: Tipo de modelo ('openai', 'local', 'keyword')
            
        Returns:
            Instância do classificador
        """
        if model_type is None:
            model_type = os.getenv('MODEL_TYPE', 'openai')
        
        logger.info(f"Criando classificador do tipo: {model_type}")
        
        if model_type == 'openai':
            classifier = OpenAIClassifier(config)
            # Verifica se foi inicializado corretamente
            if hasattr(classifier, 'client') and classifier.client is None:
                logger.warning("Fallback para KeywordClassifier")
                return KeywordClassifier(config)
            return classifier
        
        elif model_type == 'local':
            classifier = LocalModelClassifier(config)
            if not hasattr(classifier, 'classifier') or classifier.classifier is None:
                logger.warning("Fallback para KeywordClassifier")
                return KeywordClassifier(config)
            return classifier
        
        else:
            return KeywordClassifier(config)


if __name__ == "__main__":
    # Teste básico
    from utils import load_config
    
    config = load_config()
    
    # Testa classificador de keywords
    classifier = KeywordClassifier(config)
    
    test_logs = [
        "Usuario admin realizou login com sucesso",
        "Tentativa de acesso negada ao arquivo /etc/passwd",
        "Possivel ataque de forca bruta detectado"
    ]
    
    for log in test_logs:
        result = classifier.classify(log)
        print(f"\nLog: {log}")
        print(f"Risco: {result['risk_level']} (confiança: {result['confidence']:.2f})")