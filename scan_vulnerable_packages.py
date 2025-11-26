import csv
import json
import os
import re
import argparse
import sys
import subprocess
from typing import Dict, List, Set, Any

# Configuration
IOCS_FILE = 'consolidated_iocs.csv'
REPOS_FILE = 'repos_with_package_json.csv'
REPORT_FILE = 'vulnerability_report.csv'

def load_iocs(filepath: str) -> Dict[str, Set[str]]:
    """
    Loads IOCs from the CSV file.
    Returns a dictionary: { package_name: {set_of_affected_versions} }
    """
    iocs = {}
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                pkg_name = row['package_name'].strip()
                versions_str = row['package_versions']
                # Handle comma-separated versions
                versions = {v.strip() for v in versions_str.split(',') if v.strip()}
                iocs[pkg_name] = versions
    except FileNotFoundError:
        print(f"Error: IOC file '{filepath}' not found.")
        sys.exit(1)
    return iocs

def parse_package_lock(filepath: str) -> Dict[str, str]:
    """
    Parses package-lock.json and returns a dict of {package_name: version}.
    Supports lockfile versions 1, 2, and 3.
    """
    dependencies = {}
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
            
        # Handle 'packages' (lockfile v2/v3) - flat structure
        if 'packages' in data:
            for pkg_path, pkg_data in data['packages'].items():
                # pkg_path is usually "node_modules/pkgname" or "" for root
                if not pkg_path: continue # Skip root
                
                # Extract package name from path if name not in body
                # usually "node_modules/name"
                parts = pkg_path.split('node_modules/')
                if len(parts) > 1:
                    name = parts[-1]
                else:
                    name = pkg_data.get('name')
                
                version = pkg_data.get('version')
                if name and version:
                    dependencies[name] = version

        # Handle 'dependencies' (lockfile v1 or legacy fallback)
        # Note: v2/v3 also have 'dependencies' for backward compat, but 'packages' is more complete.
        # If we already found stuff in 'packages', we might not need this, but v1 only has this.
        if not dependencies and 'dependencies' in data:
            def extract_deps(deps):
                for name, info in deps.items():
                    version = info.get('version')
                    if version:
                        dependencies[name] = version
                    # Recurse for nested dependencies
                    if 'dependencies' in info:
                        extract_deps(info['dependencies'])
            
            extract_deps(data['dependencies'])
            
    except json.JSONDecodeError:
        print(f"Warning: Could not parse JSON in {filepath}")
    except Exception as e:
        print(f"Warning: Error reading {filepath}: {e}")
        
    return dependencies

def parse_yarn_lock(filepath: str) -> Dict[str, str]:
    """
    Parses yarn.lock and returns a dict of {package_name: version}.
    Uses regex to find resolved versions.
    """
    dependencies = {}
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
            
        # Regex to match blocks like:
        # "package-name@version", package-name@^1.0.0:
        #   version "1.2.3"
        
        # This is a simplified parser. 
        # It looks for lines starting with a package definition (not indented)
        # followed eventually by an indented "version" line.
        
        # Split by double newlines often separates blocks, but not always reliable.
        # Let's iterate line by line.
        
        current_packages = []
        
        for line in content.splitlines():
            if line.startswith('#') or not line.strip():
                continue
                
            if not line.startswith(' '):
                # This is a definition line, e.g. "pkg@v1, pkg@v2:"
                # Remove trailing colon and quotes
                line = line.strip().rstrip(':')
                parts = line.split(',')
                current_packages = []
                for part in parts:
                    part = part.strip().strip('"')
                    # Extract name. Name is everything before the last @, unless it starts with @ (scoped)
                    # Pattern: name@range
                    last_at = part.rfind('@')
                    if last_at > 0:
                        name = part[:last_at]
                        current_packages.append(name)
            
            elif line.strip().startswith('version '):
                # version "1.2.3"
                version_match = re.search(r'version\s+"?([^"\s]+)"?', line)
                if version_match and current_packages:
                    version = version_match.group(1)
                    for pkg_name in current_packages:
                        dependencies[pkg_name] = version
                    current_packages = [] # Reset after finding version
                    
    except Exception as e:
        print(f"Warning: Error reading {filepath}: {e}")
        
    return dependencies

def scan_repo(repo_path: str, iocs: Dict[str, Set[str]]) -> List[Dict]:
    """
    Scans a repository for lock files and checks against IOCs.
    """
    findings = []
    
    if not os.path.exists(repo_path):
        print(f"Skipping {repo_path} (not found)")
        return findings

    print(f"Scanning {repo_path}...")

    for root, dirs, files in os.walk(repo_path):
        # Skip node_modules to speed up and avoid noise
        if 'node_modules' in dirs:
            dirs.remove('node_modules')
            
        for file in files:
            file_path = os.path.join(root, file)
            deps = {}
            
            if file == 'package-lock.json':
                deps = parse_package_lock(file_path)
            elif file == 'yarn.lock':
                deps = parse_yarn_lock(file_path)
            else:
                continue
                
            # Check dependencies against IOCs
            for pkg_name, version in deps.items():
                if pkg_name in iocs:
                    affected_versions = iocs[pkg_name]
                    is_affected = version in affected_versions
                    
                    if is_affected: # Only report if version matches? Or report presence?
                        # User asked: "Report whether affected packages are present and whether affected versions are."
                        # So we report if the package is found, and flag if the version is bad.
                        
                        finding = {
                            'repository': repo_path,
                            'file': file_path,
                            'package': pkg_name,
                            'installed_version': version,
                            'affected_versions': '; '.join(affected_versions),
                            'is_vulnerable': True
                        }
                        findings.append(finding)
                        print(f"  [!] Found vulnerable package: {pkg_name}@{version} in {file}")
                    else:
                         # Optional: Report presence of package even if version is safe?
                         # "Report whether affected packages are present and whether affected versions are"
                         # This implies reporting the package presence regardless, but distinguishing vulnerability.
                         finding = {
                            'repository': repo_path,
                            'file': file_path,
                            'package': pkg_name,
                            'installed_version': version,
                            'affected_versions': '; '.join(affected_versions),
                            'is_vulnerable': False
                        }
                         findings.append(finding)
                         # print(f"  [i] Found package {pkg_name}@{version} (safe) in {file}")

    return findings

def clone_repo(repo_name: str, target_dir: str) -> bool:
    """
    Clones the repository from GitHub using sparse checkout to only get lock files.
    """
    github_url = f"https://github.com/{repo_name}.git"
    print(f"Cloning {github_url} into {target_dir} (sparse)...")
    
    if os.path.exists(target_dir):
        return True

    try:
        os.makedirs(target_dir)
        
        # Initialize git repo
        subprocess.run(["git", "init"], cwd=target_dir, check=True, stdout=subprocess.DEVNULL)
        
        # Add remote
        subprocess.run(["git", "remote", "add", "origin", github_url], cwd=target_dir, check=True, stdout=subprocess.DEVNULL)
        
        # Configure sparse checkout
        subprocess.run(["git", "config", "core.sparseCheckout", "true"], cwd=target_dir, check=True, stdout=subprocess.DEVNULL)
        
        sparse_info_dir = os.path.join(target_dir, ".git", "info")
        if not os.path.exists(sparse_info_dir):
            os.makedirs(sparse_info_dir)
            
        with open(os.path.join(sparse_info_dir, "sparse-checkout"), "w") as f:
            f.write("**/package-lock.json\n")
            f.write("**/yarn.lock\n")
            
        # Pull shallow copy
        subprocess.run(["git", "pull", "--depth", "1", "origin", "HEAD"], cwd=target_dir, check=True, stdout=subprocess.DEVNULL)
        
    except subprocess.CalledProcessError as e:
        print(f"Error cloning {repo_name}: {e}")
        return False
    except Exception as e:
        print(f"Error setting up sparse checkout for {repo_name}: {e}")
        return False
    return True

def main():
    parser = argparse.ArgumentParser(description='Scan repos for vulnerable packages.')
    parser.add_argument('--repos-root', default='.', help='Root directory containing the repositories')
    parser.add_argument('--repos-list', default=REPOS_FILE, help='CSV file listing repositories to scan')
    args = parser.parse_args()

    print("Loading IOCs...")
    iocs = load_iocs(IOCS_FILE)
    print(f"Loaded {len(iocs)} IOCs.")

    print(f"Reading repository list from {args.repos_list}...")
    repos_to_scan = set()
    try:
        with open(args.repos_list, 'r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                # Assuming 'repository' column holds the folder name/path
                repos_to_scan.add(row['repository'])
    except FileNotFoundError:
        print(f"Error: Repo list file '{REPOS_FILE}' not found.")
        sys.exit(1)

    print(f"Found {len(repos_to_scan)} unique repositories to scan.")

    # Initialize report file with header
    fieldnames = ['repository', 'file', 'package', 'installed_version', 'is_vulnerable', 'affected_versions']
    try:
        with open(REPORT_FILE, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
    except Exception as e:
        print(f"Error initializing report file: {e}")
        sys.exit(1)

    print(f"Scanning and writing results to {REPORT_FILE}...")

    for repo_name in repos_to_scan:
        # Construct full path. 
        # If repo_name is "owner/repo", and we are in root, we expect "root/owner/repo"
        repo_path = os.path.join(args.repos_root, repo_name)
        
        # Clone repo if not exists
        if not os.path.exists(repo_path):
            if not clone_repo(repo_name, repo_path):
                continue
        
        findings = scan_repo(repo_path, iocs)
        
        # Generate brief console report
        vulnerable_count = sum(1 for f in findings if f['is_vulnerable'])
        print(f"\n--- Summary for {repo_name} ---")
        if vulnerable_count > 0:
            print(f"Status: \033[91mVULNERABLE\033[0m") # Red text
            print(f"Found {vulnerable_count} vulnerable package(s).")
        else:
            print(f"Status: \033[92mCLEAN\033[0m") # Green text
            print(f"No vulnerabilities found.")
        print("-" * 40 + "\n")

        # Ensure every repo has at least one entry in the report
        if not findings:
            findings = [{
                'repository': repo_path,
                'file': 'N/A',
                'package': 'N/A',
                'installed_version': 'N/A',
                'is_vulnerable': False,
                'affected_versions': 'N/A'
            }]

        try:
            with open(REPORT_FILE, 'a', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writerows(findings)
        except Exception as e:
            print(f"Error appending to report: {e}")

    print("Done.")

if __name__ == "__main__":
    main()
