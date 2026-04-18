from __future__ import annotations
import docx

def read_docx(file_path):
    doc = docx.Document(file_path)
    full_text = []
    for para in doc.paragraphs:
        full_text.append(para.text)
    return "\n".join(full_text)

if __name__ == "__main__":
    file_path = "NetworkProject_Report.docx"
    text = read_docx(file_path)
    print(text)
