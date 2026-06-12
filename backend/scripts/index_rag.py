"""
Build ChromaDB index from project docs and MITRE ATT&CK snippets.
Run: python scripts/index_rag.py
"""

import json
import sys
from pathlib import Path

import chromadb
from pypdf import PdfReader

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.config import settings  # noqa: E402
from app.cognitive.embeddings import TfidfEmbeddingFunction  # noqa: E402

CHUNK_SIZE = 500


def chunk_text(text: str, chunk_size: int = CHUNK_SIZE) -> list[str]:
    words = text.split()
    chunks = []
    for i in range(0, len(words), chunk_size):
        chunk = " ".join(words[i : i + chunk_size])
        if chunk.strip():
            chunks.append(chunk)
    return chunks


def load_pdf_chunks(docs_dir: Path) -> list[tuple[str, dict]]:
    chunks = []
    for pdf_path in docs_dir.glob("*.pdf"):
        try:
            reader = PdfReader(str(pdf_path))
            full_text = ""
            for page in reader.pages:
                full_text += page.extract_text() or ""
            for i, chunk in enumerate(chunk_text(full_text)):
                chunks.append(
                    (chunk, {"source": pdf_path.name, "chunk": i, "type": "project_doc"})
                )
        except Exception as e:
            print(f"Warning: could not read {pdf_path}: {e}")
    return chunks


def load_mitre_chunks(mitre_path: Path) -> list[tuple[str, dict]]:
    chunks = []
    data = json.loads(mitre_path.read_text(encoding="utf-8"))
    for tech in data:
        text = (
            f"MITRE ATT&CK {tech['id']}: {tech['name']}\n"
            f"{tech['description']}\n"
            f"Mitigations: {', '.join(tech['mitigations'])}"
        )
        chunks.append((text, {"source": "mitre", "technique_id": tech["id"], "type": "mitre"}))
    return chunks


def index_documents():
    chroma_path = Path(settings.chroma_path)
    chroma_path.mkdir(parents=True, exist_ok=True)

    docs_dir = BACKEND_DIR.parent / "docs"
    mitre_path = BACKEND_DIR / "data" / "mitre" / "techniques.json"

    all_chunks: list[tuple[str, dict]] = []
    all_chunks.extend(load_pdf_chunks(docs_dir))
    all_chunks.extend(load_mitre_chunks(mitre_path))

    if not all_chunks:
        print("No documents to index.")
        return

    client = chromadb.PersistentClient(path=str(chroma_path))
    documents = [c[0] for c in all_chunks]
    metadatas = [c[1] for c in all_chunks]

    embed_fn = TfidfEmbeddingFunction()
    embed_fn.fit(documents)

    try:
        client.delete_collection("cyberbrain_knowledge")
    except Exception:
        pass

    collection = client.create_collection(
        name="cyberbrain_knowledge",
        embedding_function=embed_fn,
    )

    ids = [f"doc_{i}" for i in range(len(all_chunks))]

    batch_size = 50
    for i in range(0, len(documents), batch_size):
        collection.add(
            ids=ids[i : i + batch_size],
            documents=documents[i : i + batch_size],
            metadatas=metadatas[i : i + batch_size],
        )

    print(f"Indexed {len(documents)} chunks into {chroma_path}")


if __name__ == "__main__":
    index_documents()
