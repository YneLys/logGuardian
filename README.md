# LogGuardian

Sistema inteligente de análise de logs de segurança que utiliza IA para classificar automaticamente o nível de risco de eventos, auxiliando equipes de segurança na identificação e priorização de incidentes.

## Descrição

O LogGuardian é uma ferramenta que combina análise de dados com inteligência artificial para processar logs de segurança, classificando eventos em níveis de risco (baixo, médio, alto) e fornecendo insights através de um dashboard interativo.

## Funcionalidades

- Importação de logs via arquivos TXT
- Análise automatizada usando IA (OpenAI ou modelos locais)
- Classificação de risco em três níveis (Baixo, Médio, Alto)
- Dashboard interativo com visualizações
- Exportação de relatórios
- Histórico de análises
- Detecção de padrões anômalos

## Tecnologias

- Python 3.9+
- Pandas (análise de dados)
- OpenAI API / HuggingFace Transformers
- Streamlit (interface web)
- SQLite (armazenamento local)
- Poetry (gerenciamento de dependências)

## Requisitos

- Python 3.9 ou superior
- Pip ou Poetry
- Chave API da OpenAI (opcional, para uso da API)

## Instalação

### 1. Clone o repositório

```bash
git clone https://github.com/seu-usuario/logguardian.git
cd logguardian
```

### 2. Crie um ambiente virtual

```bash
python -m venv venv
source venv/bin/activate  # Linux/Mac
# ou
venv\Scripts\activate  # Windows
```

### 3. Instale as dependências

```bash
pip install -r requirements.txt
```

### 4. Configure as variáveis de ambiente

Crie um arquivo `.env` na raiz do projeto:

```env
OPENAI_API_KEY=sua_chave_aqui
MODEL_TYPE=openai  # ou 'local' para usar modelo HuggingFace
LOG_LEVEL=INFO
MAX_LOG_SIZE_MB=50
```

**IMPORTANTE:** Nunca commite o arquivo `.env` no repositório. O arquivo `.gitignore` já está configurado para ignorá-lo.

## Estrutura do Projeto

```
logguardian/
│
├── src/
│   ├── __init__.py
│   ├── analyzer.py          # Lógica de análise de logs
│   ├── classifier.py        # Classificação com IA
│   ├── database.py          # Gerenciamento do banco de dados
│   └── utils.py             # Funções auxiliares
│
├── app/
│   └── streamlit_app.py     # Interface Streamlit
│
├── data/
│   ├── sample_logs.txt      # Logs de exemplo
│   └── processed/           # Logs processados
│
├── models/
│   └── local_model/         # Modelos locais (se usar)
│
├── tests/
│   ├── __init__.py
│   ├── test_analyzer.py
│   └── test_classifier.py
│
├── .env.example             # Exemplo de configuração
├── .gitignore
├── requirements.txt
├── README.md
└── config.yaml              # Configurações gerais
```

## Uso

### Iniciar o dashboard

```bash
streamlit run app/streamlit_app.py
```

Acesse `http://localhost:8501` no navegador.

### Análise via linha de comando

```bash
python -m src.analyzer --input data/sample_logs.txt --output data/processed/resultado.json
```

## Formato dos Logs

O sistema aceita logs em formato de texto simples. Cada linha deve conter um evento de log. Exemplo:

```
2025-01-15 10:23:45 [INFO] Usuario admin realizou login com sucesso
2025-01-15 10:24:12 [WARNING] Tentativa de acesso negada ao arquivo /etc/passwd
2025-01-15 10:25:33 [ERROR] Multiplas falhas de autenticacao detectadas do IP 192.168.1.100
2025-01-15 10:26:01 [CRITICAL] Possivel ataque de forca bruta identificado
```

## Classificação de Risco

O sistema classifica eventos em três categorias:

- **Baixo:** Eventos informativos e operações normais
- **Médio:** Avisos e comportamentos suspeitos que requerem atenção
- **Alto:** Eventos críticos e possíveis incidentes de segurança

## Configuração Avançada

### Usando modelo local (HuggingFace)

No arquivo `.env`, configure:

```env
MODEL_TYPE=local
LOCAL_MODEL_NAME=distilbert-base-uncased
```

### Ajustando sensibilidade

No arquivo `config.yaml`:

```yaml
classification:
  thresholds:
    low: 0.3
    medium: 0.6
    high: 0.8
  
  keywords:
    high_risk:
      - "ataque"
      - "brute force"
      - "unauthorized"
    medium_risk:
      - "failed login"
      - "access denied"
```

## Segurança

### Boas práticas implementadas

- Variáveis de ambiente para credenciais sensíveis
- Validação de entrada de dados
- Sanitização de logs antes do processamento
- Limitação de tamanho de arquivos
- Logs de auditoria
- Criptografia de dados sensíveis em repouso
- Rate limiting para chamadas à API

### Recomendações

1. Mantenha suas chaves API seguras e nunca as compartilhe
2. Use HTTPS em produção
3. Implemente autenticação para o dashboard
4. Revise regularmente os logs de acesso
5. Mantenha as dependências atualizadas

## Testes

Execute os testes unitários:

```bash
pytest tests/
```

Com cobertura:

```bash
pytest --cov=src tests/
```

## Desenvolvimento

### Instalação para desenvolvimento

```bash
pip install -r requirements-dev.txt
pre-commit install
```

### Padrões de código

- PEP 8 para estilo de código Python
- Type hints obrigatórios
- Docstrings em todas as funções públicas
- Máximo de 88 caracteres por linha (Black formatter)

### Contribuindo

1. Faça um fork do projeto
2. Crie uma branch para sua feature (`git checkout -b feature/MinhaFeature`)
3. Commit suas mudanças (`git commit -m 'Adiciona MinhaFeature'`)
4. Push para a branch (`git push origin feature/MinhaFeature`)
5. Abra um Pull Request

## Solução de Problemas

### Erro de autenticação OpenAI

Verifique se a chave API está correta no arquivo `.env` e se possui créditos na conta.

### Erro ao processar logs grandes

Ajuste o valor `MAX_LOG_SIZE_MB` no arquivo `.env` ou divida o arquivo em partes menores.

### Modelo local não carrega

Certifique-se de ter memória RAM suficiente e que o modelo foi baixado corretamente.

## Licença

Este projeto está licenciado sob a MIT License - veja o arquivo LICENSE para detalhes.

## Contato

Para questões, sugestões ou reportar problemas, abra uma issue no GitHub.

## Roadmap

- Suporte a múltiplos formatos de log (JSON, Syslog)
- Integração com SIEM
- Alertas em tempo real via webhook
- API REST para integração
- Machine Learning para detecção de anomalias
- Suporte a análise em lote distribuída

## Agradecimentos

Desenvolvido como parte de um projeto de demonstração de integração entre IA generativa e segurança da informação.