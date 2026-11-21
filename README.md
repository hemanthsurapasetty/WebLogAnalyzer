# WebLogAnalyzer

An AI-powered web log analysis and cybersecurity assistant built using **LangGraph**, **LangChain**, and **Groq (`openai/gpt-oss-120b`)**, backed by **SQLite** storage.

## Features
- **Automated Log Analysis Pipeline**: Ingests web access and error logs, formats them with structured Pydantic schemas, and uses LLM intelligence to classify and generate behavioral descriptions.
- **Persistent SQLite Storage**: Stores analyzed access logs and error logs in a queryable local database (`logs.db`).
- **Conversational Security Assistant**: Interactive agent equipped with tools to query access and error logs across the entire network or by specific IP addresses.
- **Dynamic Context Summarization**: Tracks token usage and summarizes previous chat history automatically once thresholds are reached to keep the context window compact and efficient.
- **Thread Checkpointing**: Supports state persistence across multi-turn sessions using `AsyncSqliteSaver`.

## Project Structure
```
WebLogAnalyzer/
├── .env.example              # Environment variables template
├── .gitignore                # Git ignore rules (secrets, venv, databases)
├── requirements.txt          # Python dependencies
└── llm_part/
    ├── PROMPTS.py            # System prompts and instructions
    ├── tools_for_model.py    # Structured tools for SQLite database retrieval
    ├── analysis_file.py      # LangGraph workflow for log analysis and DB ingestion
    └── chatbot.py            # LangGraph conversational assistant with tools and memory
```

## Setup & Installation

1. **Clone the repository**:
   ```bash
   git clone https://github.com/hemanthsurapasetty/WebLogAnalyzer.git
   cd WebLogAnalyzer
   ```

2. **Create and activate a virtual environment**:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure Environment Variables**:
   Copy the example environment file and add your Groq API key:
   ```bash
   cp .env.example .env
   ```
   Edit `.env`:
   ```env
   GROQ_API_KEY=your_groq_api_key_here
   ```

## Usage

### 1. Run Log Analysis & Ingestion
```bash
python3 llm_part/analysis_file.py
```

### 2. Run Interactive Security Chatbot
```bash
python3 llm_part/chatbot.py
```
