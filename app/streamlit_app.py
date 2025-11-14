"""
Dashboard Streamlit para LogGuardian
"""

import streamlit as st
import pandas as pd
import sys
import os
from pathlib import Path
from datetime import datetime
import plotly.express as px
import plotly.graph_objects as go

# Adiciona o diretório src ao path
sys.path.append(str(Path(__file__).parent.parent / 'src'))

from analyzer import LogAnalyzer
from database import DatabaseManager
from utils import load_config, create_directories, format_risk_level, get_risk_color

# Configuração da página
st.set_page_config(
    page_title="LogGuardian - Análise Inteligente de Logs",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# CSS customizado
st.markdown("""
<style>
    .metric-card {
        background-color: #f0f2f6;
        padding: 20px;
        border-radius: 10px;
        border-left: 5px solid;
    }
    .high-risk {
        border-left-color: #FF4B4B;
    }
    .medium-risk {
        border-left-color: #FFA500;
    }
    .low-risk {
        border-left-color: #00CC00;
    }
    .stAlert {
        margin-top: 10px;
    }
</style>
""", unsafe_allow_html=True)


def initialize_session_state():
    """Inicializa o estado da sessão"""
    if 'analyzer' not in st.session_state:
        create_directories()
        st.session_state.analyzer = LogAnalyzer()
    
    if 'db' not in st.session_state:
        st.session_state.db = DatabaseManager()
    
    if 'analysis_results' not in st.session_state:
        st.session_state.analysis_results = None
    
    if 'config' not in st.session_state:
        st.session_state.config = load_config()


def display_header():
    """Exibe o cabeçalho do dashboard"""
    col1, col2 = st.columns([3, 1])
    
    with col1:
        st.title("🛡️ LogGuardian")
        st.markdown("### Análise Inteligente de Logs de Segurança")
    
    with col2:
        st.markdown("<br>", unsafe_allow_html=True)
        model_type = os.getenv('MODEL_TYPE', 'openai')
        st.info(f"Modelo: {model_type.upper()}")


def display_metrics(stats: dict):
    """Exibe métricas em cards"""
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric(
            label="Total de Logs",
            value=stats.get('total', 0),
            delta=None
        )
    
    with col2:
        high = stats.get('high_risk', 0)
        total = stats.get('total', 1)
        percentage = (high / total * 100) if total > 0 else 0
        
        st.markdown(
            f'<div class="metric-card high-risk">'
            f'<h3>Alto Risco</h3>'
            f'<h1>{high}</h1>'
            f'<p>{percentage:.1f}% do total</p>'
            f'</div>',
            unsafe_allow_html=True
        )
    
    with col3:
        medium = stats.get('medium_risk', 0)
        percentage = (medium / total * 100) if total > 0 else 0
        
        st.markdown(
            f'<div class="metric-card medium-risk">'
            f'<h3>Risco Médio</h3>'
            f'<h1>{medium}</h1>'
            f'<p>{percentage:.1f}% do total</p>'
            f'</div>',
            unsafe_allow_html=True
        )
    
    with col4:
        low = stats.get('low_risk', 0)
        percentage = (low / total * 100) if total > 0 else 0
        
        st.markdown(
            f'<div class="metric-card low-risk">'
            f'<h3>Baixo Risco</h3>'
            f'<h1>{low}</h1>'
            f'<p>{percentage:.1f}% do total</p>'
            f'</div>',
            unsafe_allow_html=True
        )


def create_risk_distribution_chart(stats: dict):
    """Cria gráfico de distribuição de risco"""
    data = {
        'Nível de Risco': ['Alto', 'Médio', 'Baixo'],
        'Quantidade': [
            stats.get('high_risk', 0),
            stats.get('medium_risk', 0),
            stats.get('low_risk', 0)
        ],
        'Cor': ['#FF4B4B', '#FFA500', '#00CC00']
    }
    
    df = pd.DataFrame(data)
    
    fig = px.pie(
        df,
        values='Quantidade',
        names='Nível de Risco',
        title='Distribuição de Risco',
        color='Nível de Risco',
        color_discrete_map={
            'Alto': '#FF4B4B',
            'Médio': '#FFA500',
            'Baixo': '#00CC00'
        }
    )
    
    fig.update_traces(textposition='inside', textinfo='percent+label')
    fig.update_layout(showlegend=True)
    
    return fig


def create_timeline_chart(results: list):
    """Cria gráfico de linha temporal"""
    if not results:
        return None
    
    # Filtra resultados com timestamp
    data_with_time = [r for r in results if r.get('timestamp')]
    
    if not data_with_time:
        return None
    
    df = pd.DataFrame(data_with_time)
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df = df.sort_values('timestamp')
    
    # Agrupa por hora e nível de risco
    df['hour'] = df['timestamp'].dt.floor('H')
    grouped = df.groupby(['hour', 'risk_level']).size().reset_index(name='count')
    
    fig = px.line(
        grouped,
        x='hour',
        y='count',
        color='risk_level',
        title='Eventos ao Longo do Tempo',
        labels={'hour': 'Hora', 'count': 'Quantidade de Eventos', 'risk_level': 'Nível de Risco'},
        color_discrete_map={
            'ALTO': '#FF4B4B',
            'MEDIO': '#FFA500',
            'BAIXO': '#00CC00'
        }
    )
    
    return fig


def display_log_table(results: list, risk_filter: str = None):
    """Exibe tabela de logs"""
    if not results:
        st.info("Nenhum log para exibir")
        return
    
    df = pd.DataFrame(results)
    
    # Filtra por nível de risco se especificado
    if risk_filter and risk_filter != "Todos":
        risk_map = {'Alto': 'ALTO', 'Médio': 'MEDIO', 'Baixo': 'BAIXO'}
        df = df[df['risk_level'] == risk_map.get(risk_filter, risk_filter)]
    
    # Seleciona colunas relevantes
    display_columns = ['line_number', 'log_message', 'risk_level', 'confidence', 'log_level']
    available_columns = [col for col in display_columns if col in df.columns]
    
    if available_columns:
        df_display = df[available_columns].copy()
        
        # Formata colunas
        if 'risk_level' in df_display.columns:
            df_display['risk_level'] = df_display['risk_level'].apply(format_risk_level)
        
        if 'confidence' in df_display.columns:
            df_display['confidence'] = df_display['confidence'].apply(lambda x: f"{x:.2%}")
        
        # Renomeia colunas
        column_names = {
            'line_number': 'Linha',
            'log_message': 'Mensagem',
            'risk_level': 'Risco',
            'confidence': 'Confiança',
            'log_level': 'Severidade'
        }
        
        df_display = df_display.rename(columns=column_names)
        
        # Exibe tabela
        st.dataframe(
            df_display,
            use_container_width=True,
            hide_index=True
        )
        
        # Botão de download
        csv = df_display.to_csv(index=False).encode('utf-8')
        st.download_button(
            label="📥 Baixar CSV",
            data=csv,
            file_name=f"logguardian_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            mime='text/csv'
        )


def analyze_file_interface():
    """Interface para análise de arquivo"""
    st.header("📂 Analisar Arquivo de Log")
    
    col1, col2 = st.columns([2, 1])
    
    with col1:
        uploaded_file = st.file_uploader(
            "Selecione um arquivo de log",
            type=['txt', 'log'],
            help="Arquivos de log em formato texto (.txt ou .log)"
        )
    
    with col2:
        st.markdown("<br>", unsafe_allow_html=True)
        use_sample = st.checkbox("Usar arquivo de exemplo", value=False)
    
    if use_sample:
        sample_path = "data/sample_logs.txt"
        if os.path.exists(sample_path):
            st.success(f"Usando arquivo de exemplo: {sample_path}")
            uploaded_file = sample_path
        else:
            st.error("Arquivo de exemplo não encontrado")
            return
    
    if uploaded_file:
        if st.button("🔍 Iniciar Análise", type="primary"):
            with st.spinner("Analisando logs... Isso pode levar alguns momentos."):
                try:
                    # Salva arquivo temporário se for upload
                    if not use_sample:
                        temp_path = f"data/uploads/{uploaded_file.name}"
                        with open(temp_path, "wb") as f:
                            f.write(uploaded_file.getvalue())
                        file_path = temp_path
                    else:
                        file_path = uploaded_file
                    
                    # Cria barra de progresso
                    progress_bar = st.progress(0)
                    status_text = st.empty()
                    
                    def progress_callback(current, total):
                        progress = current / total
                        progress_bar.progress(progress)
                        status_text.text(f"Processando: {current}/{total} logs")
                    
                    # Analisa arquivo
                    results = st.session_state.analyzer.analyze_file(
                        file_path,
                        save_to_db=True,
                        progress_callback=progress_callback
                    )
                    
                    st.session_state.analysis_results = results
                    
                    progress_bar.empty()
                    status_text.empty()
                    
                    st.success("✅ Análise concluída com sucesso!")
                    st.balloons()
                    
                except Exception as e:
                    st.error(f"❌ Erro durante a análise: {str(e)}")
                    st.exception(e)


def display_analysis_results():
    """Exibe resultados da análise"""
    results = st.session_state.analysis_results
    
    if not results:
        st.info("Nenhuma análise realizada ainda. Use a seção acima para analisar um arquivo de log.")
        return
    
    st.header("📊 Resultados da Análise")
    
    # Métricas
    st.subheader("Resumo Geral")
    display_metrics(results['statistics'])
    
    st.markdown("---")
    
    # Gráficos
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("Distribuição de Risco")
        fig_dist = create_risk_distribution_chart(results['statistics'])
        st.plotly_chart(fig_dist, use_container_width=True)
    
    with col2:
        st.subheader("Eventos ao Longo do Tempo")
        fig_timeline = create_timeline_chart(results['results'])
        if fig_timeline:
            st.plotly_chart(fig_timeline, use_container_width=True)
        else:
            st.info("Dados de timestamp não disponíveis para este gráfico")
    
    st.markdown("---")
    
    # Tabela de logs
    st.subheader("Detalhes dos Logs")
    
    col1, col2 = st.columns([3, 1])
    
    with col1:
        risk_filter = st.selectbox(
            "Filtrar por nível de risco:",
            ["Todos", "Alto", "Médio", "Baixo"]
        )
    
    with col2:
        st.markdown("<br>", unsafe_allow_html=True)
        show_count = min(len(results['results']), 100)
        st.info(f"Exibindo até {show_count} logs")
    
    display_log_table(results['results'][:100], risk_filter)
    
    # Logs de alto risco em destaque
    if results['statistics']['high_risk'] > 0:
        st.markdown("---")
        st.subheader("⚠️ Logs de Alto Risco - Atenção Necessária")
        
        high_risk_logs = [log for log in results['results'] if log['risk_level'] == 'ALTO']
        
        for i, log in enumerate(high_risk_logs[:10], 1):
            with st.expander(f"🚨 Log {log.get('line_number', i)} - Confiança: {log.get('confidence', 0):.1%}"):
                st.code(log.get('log_message', ''), language=None)
                
                col1, col2, col3 = st.columns(3)
                with col1:
                    st.metric("Nível de Risco", format_risk_level(log['risk_level']))
                with col2:
                    st.metric("Confiança", f"{log.get('confidence', 0):.1%}")
                with col3:
                    st.metric("Método", log.get('method', 'N/A').upper())


def display_history():
    """Exibe histórico de análises"""
    st.header("📜 Histórico de Análises")
    
    recent_sessions = st.session_state.db.get_recent_sessions(limit=20)
    
    if not recent_sessions:
        st.info("Nenhuma análise anterior encontrada")
        return
    
    for session in recent_sessions:
        session_data = session.to_dict()
        
        with st.expander(
            f"📁 {session_data['source_file']} - "
            f"{session_data['start_time']}"
        ):
            col1, col2, col3, col4 = st.columns(4)
            
            with col1:
                st.metric("Total", session_data['total_logs'])
            with col2:
                st.metric("Alto Risco", session_data['high_risk_count'])
            with col3:
                st.metric("Risco Médio", session_data['medium_risk_count'])
            with col4:
                st.metric("Baixo Risco", session_data['low_risk_count'])
            
            st.caption(f"Sessão ID: {session_data['session_id']}")
            st.caption(f"Status: {session_data['status']}")


def display_settings():
    """Exibe configurações do sistema"""
    st.header("⚙️ Configurações")
    
    st.subheader("Modelo de IA")
    
    model_type = st.selectbox(
        "Tipo de modelo:",
        ["openai", "local", "keyword"],
        index=0 if os.getenv('MODEL_TYPE') == 'openai' else 1,
        help="OpenAI usa GPT, Local usa HuggingFace, Keyword usa regras simples"
    )
    
    st.info(f"Modelo atual: **{os.getenv('MODEL_TYPE', 'openai').upper()}**")
    st.caption("Para alterar o modelo, edite o arquivo .env e reinicie a aplicação")
    
    st.markdown("---")
    
    st.subheader("Estatísticas do Banco de Dados")
    
    stats = st.session_state.db.get_statistics()
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.metric("Total de Análises", stats['total'])
        st.metric("Logs de Alto Risco", stats['high_risk'])
    
    with col2:
        st.metric("Logs de Risco Médio", stats['medium_risk'])
        st.metric("Logs de Baixo Risco", stats['low_risk'])
    
    st.markdown("---")
    
    st.subheader("Informações do Sistema")
    
    config = st.session_state.config
    
    st.json({
        "Versão": "1.0.0",
        "Modelo": os.getenv('MODEL_TYPE', 'openai'),
        "Banco de Dados": os.getenv('DATABASE_URL', 'sqlite:///./logguardian.db'),
        "Tamanho Máximo de Arquivo": f"{os.getenv('MAX_LOG_SIZE_MB', '50')} MB"
    })


def main():
    """Função principal"""
    initialize_session_state()
    display_header()
    
    st.markdown("---")
    
    # Sidebar
    with st.sidebar:
        st.image("https://via.placeholder.com/150x50/0066CC/FFFFFF?text=LogGuardian", use_column_width=True)
        
        st.markdown("### Navegação")
        
        page = st.radio(
            "Selecione uma página:",
            ["🔍 Análise", "📊 Resultados", "📜 Histórico", "⚙️ Configurações"],
            label_visibility="collapsed"
        )
        
        st.markdown("---")
        
        st.markdown("### Sobre")
        st.caption(
            "LogGuardian é um sistema de análise inteligente de logs "
            "que utiliza IA para classificar eventos de segurança."
        )
        
        st.markdown("---")
        
        st.caption("Versão 1.0.0")
        st.caption("© 2025 LogGuardian")
    
    # Páginas
    if page == "🔍 Análise":
        analyze_file_interface()
    
    elif page == "📊 Resultados":
        display_analysis_results()
    
    elif page == "📜 Histórico":
        display_history()
    
    elif page == "⚙️ Configurações":
        display_settings()


if __name__ == "__main__":
    main()