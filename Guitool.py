import tkinter as tk
from tkinter import filedialog, scrolledtext, messagebox, Toplevel
from tkinter import ttk 
import threading
import os
import re
import yaml
import difflib
from netmiko import ConnectHandler, NetmikoAuthenticationException
from datetime import datetime
import subprocess 
from PIL import Image, ImageTk 

# --- CONFIGURATION (Default Paths) ---
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
LIVE_BACKUP_FILE = os.path.join(SCRIPT_DIR, "live-backup-config.txt")
LIVE_VARS_FILE = os.path.join(SCRIPT_DIR, "live-extracted-vars.yml")
REPORT_FILE = os.path.join(SCRIPT_DIR, "compliance-report.log")
LOGO_FILE = os.path.join(SCRIPT_DIR, "vag_logo.png") 

# --- COLORS & FONTS ---
VAG_RED = "#c60c30"
BG_COLOR = "#ffffff"       
SECTION_BG = "#f8f9fa"     
TEXT_COLOR = "#333333"     
FONT_HEADER = ("Segoe UI", 24, "bold")
FONT_TITLE = ("Segoe UI", 12, "bold")
FONT_NORMAL = ("Segoe UI", 10)
FONT_BUTTON = ("Segoe UI", 9, "bold")

class RouterAuditApp:
    def __init__(self, root):
        self.root = root
        self.root.title("VAG Router Control Center v4.2 (Secure Console)")
        self.root.geometry("900x800")
        self.root.configure(bg=BG_COLOR) 

        # --- SECTION 0: LOGO & HEADER ---
        header_frame = tk.Frame(root, bg=BG_COLOR, pady=20)
        header_frame.pack(fill="x")

        try:
            original_image = Image.open(LOGO_FILE)
            width = 220 
            w_percent = (width / float(original_image.size[0]))
            height = int((float(original_image.size[1]) * float(w_percent)))
            resized_image = original_image.resize((width, height), Image.Resampling.LANCZOS)
            self.logo_photo = ImageTk.PhotoImage(resized_image)
            logo_label = tk.Label(header_frame, image=self.logo_photo, bg=BG_COLOR)
            logo_label.pack()
        except Exception:
            pass 

        title_label = tk.Label(header_frame, text="VAG Router Configuration", font=FONT_HEADER, bg=BG_COLOR, fg="black")
        title_label.pack(pady=(10, 0))

        # --- SECTION 1: SYSTEM CONFIGURATION ---
        settings_frame = tk.Frame(root, bg=SECTION_BG, bd=1, relief="solid")
        settings_frame.pack(fill="x", padx=20, pady=10)
        
        tk.Label(settings_frame, text="1. System Configuration", font=FONT_TITLE, bg=SECTION_BG, fg=VAG_RED).grid(row=0, column=0, sticky="w", padx=15, pady=15)

        input_grid = tk.Frame(settings_frame, bg=SECTION_BG)
        input_grid.grid(row=1, column=0, padx=15, pady=(0, 15), sticky="w")

        # Row 1
        tk.Label(input_grid, text="Router IP:", font=FONT_NORMAL, bg=SECTION_BG).grid(row=0, column=0, sticky="w", pady=5)
        self.ip_entry = tk.Entry(input_grid, width=25, font=FONT_NORMAL, bd=1, relief="solid")
        self.ip_entry.insert(0, "172.22.59.236") 
        self.ip_entry.grid(row=0, column=1, padx=(5, 20), pady=5)

        tk.Label(input_grid, text="Username:", font=FONT_NORMAL, bg=SECTION_BG).grid(row=0, column=2, sticky="w", pady=5)
        self.user_entry = tk.Entry(input_grid, width=25, font=FONT_NORMAL, bd=1, relief="solid")
        self.user_entry.grid(row=0, column=3, padx=5, pady=5)

        # Row 2
        tk.Label(input_grid, text="Password:", font=FONT_NORMAL, bg=SECTION_BG).grid(row=1, column=0, sticky="w", pady=5)
        self.pass_entry = tk.Entry(input_grid, show="●", width=25, font=FONT_NORMAL, bd=1, relief="solid") 
        self.pass_entry.grid(row=1, column=1, padx=(5, 20), pady=5)

        tk.Label(input_grid, text="Config File:", font=FONT_NORMAL, bg=SECTION_BG).grid(row=1, column=2, sticky="w", pady=5)
        self.file_path_entry = tk.Entry(input_grid, width=25, font=FONT_NORMAL, bd=1, relief="solid")
        self.file_path_entry.grid(row=1, column=3, padx=5, pady=5)
        
        browse_btn = tk.Button(input_grid, text="Browse", font=("Segoe UI", 8), bg="#e0e0e0", command=self.browse_file)
        browse_btn.grid(row=1, column=4, padx=5)


        # --- SECTION 2: OPERATIONS ---
        ops_frame = tk.Frame(root, bg=SECTION_BG, bd=1, relief="solid")
        ops_frame.pack(fill="x", padx=20, pady=10)

        tk.Label(ops_frame, text="2. Operations", font=FONT_TITLE, bg=SECTION_BG, fg=VAG_RED).pack(anchor="w", padx=15, pady=15)

        btn_grid = tk.Frame(ops_frame, bg=SECTION_BG)
        btn_grid.pack(padx=15, pady=(0, 15), fill="x")

        def make_btn(parent, text, color, cmd, row, col, w=22):
            b = tk.Button(parent, text=text, bg=color, fg="white", font=FONT_BUTTON, width=w, height=2, 
                          relief="flat", cursor="hand2", command=cmd)
            b.grid(row=row, column=col, padx=5, pady=5)
            return b

        # Buttons
        # Note: We now use start_thread for open_ssh_console so the UI doesn't freeze during validation
        make_btn(btn_grid, "OPEN CONSOLE (SSH)", "#2196F3", lambda: self.start_thread(self.open_ssh_console), 0, 0) 
        make_btn(btn_grid, "BACKUP CONFIG", "#FF9800", lambda: self.start_thread(self.run_backup), 0, 1) 
        make_btn(btn_grid, "VIEW BACKUP", "#757575", self.open_backup_file, 0, 2) 

        make_btn(btn_grid, "SHOW DIFFERENCES", "#607D8B", self.show_diff_popup, 1, 0) 
        make_btn(btn_grid, "RUN FULL AUDIT", "#4CAF50", lambda: self.start_thread(self.run_master_audit), 1, 1) 
        
        deploy_btn = tk.Button(btn_grid, text="DEPLOY (REPLACE) CONFIGURATION", bg="#D32F2F", fg="white", 
                               font=FONT_BUTTON, width=50, height=2, relief="flat", cursor="hand2", command=self.confirm_deploy)
        deploy_btn.grid(row=2, column=0, columnspan=3, pady=(15, 0))


        # --- SECTION 3: LOG OUTPUT ---
        log_label = tk.Label(root, text="System Log Output:", font=FONT_NORMAL, bg=BG_COLOR, fg=TEXT_COLOR)
        log_label.pack(anchor="w", padx=20, pady=(10, 0))

        self.log_text = scrolledtext.ScrolledText(root, height=12, bg="#1e1e1e", fg="#00ff00", 
                                                  font=("Consolas", 10), bd=0)
        self.log_text.pack(fill="both", expand=True, padx=20, pady=(5, 20))


    # --- GUI HELPERS ---
    def browse_file(self):
        filename = filedialog.askopenfilename(initialdir=SCRIPT_DIR, title="Select Config File", filetypes=(("Text Files", "*.txt"), ("All Files", "*.*")))
        if filename:
            self.file_path_entry.delete(0, tk.END)
            self.file_path_entry.insert(0, filename)

    def log(self, message):
        self.log_text.insert(tk.END, f"[{datetime.now().strftime('%H:%M:%S')}] {message}\n")
        self.log_text.see(tk.END)

    def start_thread(self, target_function):
        t = threading.Thread(target=target_function)
        t.daemon = True
        t.start()

    # --- FEATURE 1: BACKUP CONFIG ---
    def run_backup(self):
        self.log("--- STARTING BACKUP ---")
        try:
            conn = self.get_connection()
            if not conn: return

            self.log("Connected. Downloading config...")
            config = conn.send_command("show running-config")
            conn.disconnect()

            with open(LIVE_BACKUP_FILE, 'w', encoding='utf-8') as f:
                f.write(config)
            
            self.log(f"SUCCESS: Backup saved to {os.path.basename(LIVE_BACKUP_FILE)}")
            messagebox.showinfo("Backup Complete", "Configuration has been backed up successfully.")
        except Exception as e:
            self.log(f"ERROR: {str(e)}")

    # --- FEATURE 2: OPEN BACKUP FILE ---
    def open_backup_file(self):
        if os.path.exists(LIVE_BACKUP_FILE):
            os.startfile(LIVE_BACKUP_FILE) 
            self.log("Opening backup file in text editor...")
        else:
            messagebox.showerror("Error", "No backup file found. Run 'Backup Config' first.")

    # --- FEATURE 3: DEPLOY CONFIG ---
    def confirm_deploy(self):
        golden_path = self.file_path_entry.get().strip()
        if not golden_path or not os.path.exists(golden_path):
            messagebox.showerror("Error", "Please select a valid Config File first.")
            return

        response = messagebox.askyesno("WARNING: DEPLOY CONFIG", 
            "Are you sure that you want to replace the old configuration with the new one?")
        
        if response:
            self.start_thread(self.run_deploy)

    def run_deploy(self):
        self.log("--- STARTING DEPLOYMENT ---")
        golden_path = self.file_path_entry.get().strip()
        
        try:
            conn = self.get_connection()
            if not conn: return

            self.log(f"Applying configuration from: {os.path.basename(golden_path)}")
            output = conn.send_config_from_file(golden_path)
            self.log("Configuration sent.")
            
            self.log("Saving configuration to memory...")
            conn.save_config()
            conn.disconnect()
            
            self.log("SUCCESS: Deployment Complete!")
            self.log("--- Router Output ---")
            self.log(output) 
            messagebox.showinfo("Success", "Configuration Deployed Successfully!")

        except Exception as e:
            self.log(f"CRITICAL ERROR: {str(e)}")
            messagebox.showerror("Deployment Failed", str(e))

    # --- FEATURE 4: SHOW DIFFERENCES ---
    def show_diff_popup(self):
        golden_path = self.file_path_entry.get().strip()
        
        if not os.path.exists(LIVE_BACKUP_FILE):
            messagebox.showerror("Error", "No backup found. Please click 'Backup Config' first.")
            return
        if not golden_path or not os.path.exists(golden_path):
            messagebox.showerror("Error", "Please select a Config File to compare.")
            return

        live_lines = self.get_clean_lines(LIVE_BACKUP_FILE)
        new_lines = self.get_clean_lines(golden_path)

        diff = list(difflib.unified_diff(
            live_lines, new_lines,
            fromfile='Current_Router_Config',
            tofile='New_Proposed_Config',
            lineterm=''
        ))

        popup = Toplevel(self.root)
        popup.title("Configuration Differences")
        popup.geometry("900x600")
        
        text_area = scrolledtext.ScrolledText(popup, font=("Consolas", 11), bg="#1e1e1e", fg="#d4d4d4")
        text_area.pack(fill="both", expand=True)

        text_area.tag_config("remove", foreground="#ff4444", background="#3e1a1a") 
        text_area.tag_config("add", foreground="#44ff44", background="#1a3e1a")    
        text_area.tag_config("header", foreground="#8888ff")                        

        if not diff:
            text_area.insert(tk.END, "NO DIFFERENCES FOUND.\nThe files are identical (ignoring whitespace and comments).")
        else:
            text_area.insert(tk.END, "--- Differences Found ---\n\n", "header")
            for line in diff:
                tag = "normal"
                if line.startswith('---') or line.startswith('+++'): tag = "header"
                elif line.startswith('-'): tag = "remove"
                elif line.startswith('+'): tag = "add"
                
                text_area.insert(tk.END, line + "\n", tag)

    # --- SHARED HELPERS ---
    def get_connection(self):
        ip = self.ip_entry.get().strip()
        user = self.user_entry.get().strip()
        password = self.pass_entry.get().strip()
        
        if not ip or not user:
            self.log("Error: Missing IP or Username.")
            return None

        device = {
            "device_type": "cisco_ios",
            "host": ip,
            "username": user,
            "password": password,
        }
        
        self.log(f"Connecting to {ip}...")
        return ConnectHandler(**device)

    # --- FEATURE: SECURE OPEN CONSOLE ---
    def open_ssh_console(self):
        """Pre-validates credentials before opening the black window."""
        ip = self.ip_entry.get().strip()
        user = self.user_entry.get().strip()
        password = self.pass_entry.get().strip()

        if not ip or not user or not password:
            messagebox.showerror("Error", "Please enter IP, Username, AND Password first.")
            return

        self.log(f"Verifying credentials for {ip}...")
        
        # 1. TRY TO CONNECT (VALIDATION)
        try:
            device = {
                "device_type": "cisco_ios",
                "host": ip,
                "username": user,
                "password": password,
            }
            # This is the "secret check"
            conn = ConnectHandler(**device)
            conn.disconnect()
            self.log("Credentials Verified. Opening Console...")
        except Exception as e:
            # IF THIS FAILS, WE STOP HERE.
            self.log(f"Authentication Failed: {e}")
            messagebox.showerror("Login Failed", f"Could not connect to router.\nCheck username/password.\n\nError: {e}")
            return

        # 2. ONLY IF SUCCESSFUL, LAUNCH WINDOW
        cmd_command = f'start cmd /k "echo Connecting to {ip}... && ssh -o HostKeyAlgorithms=+ssh-rsa -o KexAlgorithms=+diffie-hellman-group14-sha1 {user}@{ip}"'
        try:
            os.system(cmd_command)
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def parse_config_for_vars(self, config_text):
        found_vars = {}
        match = re.search(r"hostname\s+(\S+)", config_text)
        if match: found_vars['hostname'] = match.group(1)
        match = re.search(r"interface Vlan100[\s\S]*?ip address\s+(\S+)\s+(\S+)", config_text)
        if match:
            found_vars['vlan100_ip'] = match.group(1)
            found_vars['vlan100_mask'] = match.group(2)
        match = re.search(r"interface Vlan100[\s\S]*?ip access-group\s+(\S+)\s+in", config_text)
        if match: found_vars['vlan100_acl'] = match.group(1)
        return found_vars

    def get_clean_lines(self, file_path):
        clean_lines = []
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if not line: continue
                    if line.startswith('!') or line.startswith('Building') or line.startswith('Current config'): continue
                    line = re.sub(r'\\s*', '', line)
                    clean_lines.append(line)
            return clean_lines
        except Exception as e:
            return []

    # --- FULL AUDIT ---
    def run_master_audit(self):
        self.run_backup() 
        
        self.log("\n--- STARTING COMPLIANCE CHECK ---")
        golden_path = self.file_path_entry.get().strip()
        if not golden_path or not os.path.exists(golden_path):
            self.log("Error: Golden file not found.")
            return

        with open(LIVE_BACKUP_FILE, 'r', encoding='utf-8') as f:
            running_config = f.read()

        live_vars = self.parse_config_for_vars(running_config)
        with open(golden_path, 'r', encoding='utf-8') as f:
            new_golden_vars = self.parse_config_for_vars(f.read())

        errors = 0
        self.log("1. Variable Check:")
        for key in live_vars:
            if live_vars.get(key) == new_golden_vars.get(key):
                self.log(f"   [OK] {key}")
            else:
                errors += 1
                self.log(f"   [MISMATCH] {key}")

        self.log("\n2. Diff Check:")
        live_lines = self.get_clean_lines(LIVE_BACKUP_FILE)
        new_lines = self.get_clean_lines(golden_path)
        diff = list(difflib.unified_diff(live_lines, new_lines, lineterm=''))
        
        if not diff:
            self.log("   [OK] Configs match exactly.")
        else:
            self.log("   [!] Differences found. Click 'SHOW DIFFERENCES' to view details.")

        self.log("\n[AUDIT COMPLETE]")

if __name__ == "__main__":
    root = tk.Tk()
    app = RouterAuditApp(root)
    root.mainloop()