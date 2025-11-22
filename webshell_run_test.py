import yara
import os

# YARA 규칙 파일 경로
rule_path = "yara_test/webshell.yar"
scan_dir = "yara_test/uploads"

# YARA 규칙 컴파일
rules = yara.compile(filepath=rule_path)

# 디렉토리 스캔
for root, dirs, files in os.walk(scan_dir):
	for file in files:
		file_path = os.path.join(root, file)
		try:
			matches = rules.match(file_path)
			if matches:
				print(f"WebShell detected: {file_path} - Rule : {matches[0].rule}")
		except Exception as e:
			print(f"Error scanning {file_path}: {e}")
