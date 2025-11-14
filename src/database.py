"""
Gerenciamento de banco de dados para armazenar análises
"""

import os
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from pathlib import Path

from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, Text, JSON
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)

Base = declarative_base()


class LogAnalysis(Base):
    """
    Modelo para armazenar análises de log
    """
    __tablename__ = 'log_analyses'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.now, nullable=False)
    log_message = Column(Text, nullable=False)
    risk_level = Column(String(10), nullable=False)
    confidence = Column(Float, nullable=False)
    method = Column(String(50), nullable=False)
    details = Column(JSON, nullable=True)
    log_timestamp = Column(DateTime, nullable=True)
    log_level = Column(String(20), nullable=True)
    source_file = Column(String(255), nullable=True)
    
    def to_dict(self) -> Dict[str, Any]:
        """Converte para dicionário"""
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None,
            'log_message': self.log_message,
            'risk_level': self.risk_level,
            'confidence': self.confidence,
            'method': self.method,
            'details': self.details,
            'log_timestamp': self.log_timestamp.isoformat() if self.log_timestamp else None,
            'log_level': self.log_level,
            'source_file': self.source_file
        }


class AnalysisSession(Base):
    """
    Modelo para armazenar sessões de análise
    """
    __tablename__ = 'analysis_sessions'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(100), unique=True, nullable=False)
    start_time = Column(DateTime, default=datetime.now, nullable=False)
    end_time = Column(DateTime, nullable=True)
    total_logs = Column(Integer, default=0)
    high_risk_count = Column(Integer, default=0)
    medium_risk_count = Column(Integer, default=0)
    low_risk_count = Column(Integer, default=0)
    source_file = Column(String(255), nullable=True)
    status = Column(String(20), default='in_progress')
    
    def to_dict(self) -> Dict[str, Any]:
        """Converte para dicionário"""
        return {
            'id': self.id,
            'session_id': self.session_id,
            'start_time': self.start_time.isoformat() if self.start_time else None,
            'end_time': self.end_time.isoformat() if self.end_time else None,
            'total_logs': self.total_logs,
            'high_risk_count': self.high_risk_count,
            'medium_risk_count': self.medium_risk_count,
            'low_risk_count': self.low_risk_count,
            'source_file': self.source_file,
            'status': self.status
        }


class DatabaseManager:
    """
    Gerenciador de banco de dados
    """
    
    def __init__(self, database_url: Optional[str] = None):
        """
        Inicializa o gerenciador
        
        Args:
            database_url: URL de conexão do banco de dados
        """
        if database_url is None:
            database_url = os.getenv('DATABASE_URL', 'sqlite:///./logguardian.db')
        
        self.engine = create_engine(database_url, echo=False)
        self.SessionLocal = sessionmaker(bind=self.engine)
        
        # Cria tabelas se não existirem
        Base.metadata.create_all(self.engine)
        logger.info(f"Banco de dados inicializado: {database_url}")
    
    def get_session(self) -> Session:
        """Retorna uma nova sessão"""
        return self.SessionLocal()
    
    def save_analysis(self, analysis_data: Dict[str, Any], session: Optional[Session] = None) -> LogAnalysis:
        """
        Salva uma análise no banco de dados
        
        Args:
            analysis_data: Dados da análise
            session: Sessão do SQLAlchemy (opcional)
            
        Returns:
            Objeto LogAnalysis salvo
        """
        close_session = False
        if session is None:
            session = self.get_session()
            close_session = True
        
        try:
            analysis = LogAnalysis(
                log_message=analysis_data.get('log_message', ''),
                risk_level=analysis_data.get('risk_level', 'BAIXO'),
                confidence=analysis_data.get('confidence', 0.0),
                method=analysis_data.get('method', 'unknown'),
                details=analysis_data.get('details'),
                log_timestamp=analysis_data.get('log_timestamp'),
                log_level=analysis_data.get('log_level'),
                source_file=analysis_data.get('source_file')
            )
            
            session.add(analysis)
            session.commit()
            session.refresh(analysis)
            
            logger.debug(f"Análise salva: ID {analysis.id}")
            return analysis
            
        except Exception as e:
            session.rollback()
            logger.error(f"Erro ao salvar análise: {e}")
            raise
        finally:
            if close_session:
                session.close()
    
    def get_analyses(
        self,
        limit: int = 100,
        risk_level: Optional[str] = None,
        session: Optional[Session] = None
    ) -> List[LogAnalysis]:
        """
        Recupera análises do banco de dados
        
        Args:
            limit: Número máximo de registros
            risk_level: Filtrar por nível de risco
            session: Sessão do SQLAlchemy (opcional)
            
        Returns:
            Lista de análises
        """
        close_session = False
        if session is None:
            session = self.get_session()
            close_session = True
        
        try:
            query = session.query(LogAnalysis)
            
            if risk_level:
                query = query.filter(LogAnalysis.risk_level == risk_level.upper())
            
            query = query.order_by(LogAnalysis.timestamp.desc())
            query = query.limit(limit)
            
            return query.all()
            
        finally:
            if close_session:
                session.close()
    
    def get_statistics(self, session: Optional[Session] = None) -> Dict[str, Any]:
        """
        Calcula estatísticas das análises
        
        Args:
            session: Sessão do SQLAlchemy (opcional)
            
        Returns:
            Dicionário com estatísticas
        """
        close_session = False
        if session is None:
            session = self.get_session()
            close_session = True
        
        try:
            total = session.query(LogAnalysis).count()
            high_risk = session.query(LogAnalysis).filter(LogAnalysis.risk_level == 'ALTO').count()
            medium_risk = session.query(LogAnalysis).filter(LogAnalysis.risk_level == 'MEDIO').count()
            low_risk = session.query(LogAnalysis).filter(LogAnalysis.risk_level == 'BAIXO').count()
            
            return {
                'total': total,
                'high_risk': high_risk,
                'medium_risk': medium_risk,
                'low_risk': low_risk,
                'high_risk_percentage': (high_risk / total * 100) if total > 0 else 0,
                'medium_risk_percentage': (medium_risk / total * 100) if total > 0 else 0,
                'low_risk_percentage': (low_risk / total * 100) if total > 0 else 0
            }
            
        finally:
            if close_session:
                session.close()
    
    def create_session(self, session_data: Dict[str, Any], session: Optional[Session] = None) -> AnalysisSession:
        """
        Cria uma nova sessão de análise
        
        Args:
            session_data: Dados da sessão
            session: Sessão do SQLAlchemy (opcional)
            
        Returns:
            Objeto AnalysisSession criado
        """
        close_session = False
        if session is None:
            session = self.get_session()
            close_session = True
        
        try:
            analysis_session = AnalysisSession(
                session_id=session_data.get('session_id'),
                source_file=session_data.get('source_file')
            )
            
            session.add(analysis_session)
            session.commit()
            session.refresh(analysis_session)
            
            logger.info(f"Sessão criada: {analysis_session.session_id}")
            return analysis_session
            
        except Exception as e:
            session.rollback()
            logger.error(f"Erro ao criar sessão: {e}")
            raise
        finally:
            if close_session:
                session.close()
    
    def update_session(
        self,
        session_id: str,
        updates: Dict[str, Any],
        session: Optional[Session] = None
    ) -> Optional[AnalysisSession]:
        """
        Atualiza uma sessão de análise
        
        Args:
            session_id: ID da sessão
            updates: Dicionário com campos a atualizar
            session: Sessão do SQLAlchemy (opcional)
            
        Returns:
            Sessão atualizada ou None
        """
        close_session = False
        if session is None:
            session = self.get_session()
            close_session = True
        
        try:
            analysis_session = session.query(AnalysisSession).filter(
                AnalysisSession.session_id == session_id
            ).first()
            
            if analysis_session:
                for key, value in updates.items():
                    if hasattr(analysis_session, key):
                        setattr(analysis_session, key, value)
                
                session.commit()
                session.refresh(analysis_session)
                logger.debug(f"Sessão atualizada: {session_id}")
            
            return analysis_session
            
        except Exception as e:
            session.rollback()
            logger.error(f"Erro ao atualizar sessão: {e}")
            raise
        finally:
            if close_session:
                session.close()
    
    def get_recent_sessions(self, limit: int = 10, session: Optional[Session] = None) -> List[AnalysisSession]:
        """
        Recupera sessões recentes
        
        Args:
            limit: Número máximo de sessões
            session: Sessão do SQLAlchemy (opcional)
            
        Returns:
            Lista de sessões
        """
        close_session = False
        if session is None:
            session = self.get_session()
            close_session = True
        
        try:
            query = session.query(AnalysisSession)
            query = query.order_by(AnalysisSession.start_time.desc())
            query = query.limit(limit)
            
            return query.all()
            
        finally:
            if close_session:
                session.close()
    
    def clear_old_data(self, days: int = 30, session: Optional[Session] = None) -> int:
        """
        Remove dados antigos do banco
        
        Args:
            days: Número de dias para manter
            session: Sessão do SQLAlchemy (opcional)
            
        Returns:
            Número de registros removidos
        """
        close_session = False
        if session is None:
            session = self.get_session()
            close_session = True
        
        try:
            cutoff_date = datetime.now() - timedelta(days=days)
            
            deleted = session.query(LogAnalysis).filter(
                LogAnalysis.timestamp < cutoff_date
            ).delete()
            
            session.commit()
            logger.info(f"Removidos {deleted} registros antigos")
            
            return deleted
            
        except Exception as e:
            session.rollback()
            logger.error(f"Erro ao limpar dados antigos: {e}")
            raise
        finally:
            if close_session:
                session.close()


if __name__ == "__main__":
    # Teste básico
    db = DatabaseManager()
    
    # Teste de salvamento
    test_data = {
        'log_message': 'Teste de log',
        'risk_level': 'BAIXO',
        'confidence': 0.8,
        'method': 'test'
    }
    
    analysis = db.save_analysis(test_data)
    print(f"Análise salva com ID: {analysis.id}")
    
    # Teste de estatísticas
    stats = db.get_statistics()
    print(f"Estatísticas: {stats}")