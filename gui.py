"""
SecureVault - GUI Application
File encryption/decryption with AES, RSA, ChaCha20, and Fernet
Now with password-protected RSA keys and digital signatures!
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import os
import threading
from static import (
    aes_encrypt, aes_decrypt,
    rsa_encrypt, rsa_decrypt, generate_keypair,
    chacha_encrypt, chacha_decrypt,
    fernet_encrypt, fernet_decrypt,
    fernet_encrypt_with_key, fernet_decrypt_with_key,
    fernet_generate_key, fernet_load_key,
    sign_file, verify_signature
)


class SecureVaultGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("SecureVault - Enterprise File Encryption Tool")
        self.root.geometry("800x700")
        self.root.resizable(True, True)
        
        # Variables
        self.input_file = tk.StringVar()
        self.output_file = tk.StringVar()
        self.password = tk.StringVar()
        self.algorithm = tk.StringVar(value="AES-256-GCM")
        self.mode = tk.StringVar(value="encrypt")
        self.rsa_key_password = tk.StringVar()
        self.signature_file = tk.StringVar()
        self.verify_signature_mode = tk.BooleanVar(value=False)
        self.fernet_key_file = tk.StringVar()
        self.fernet_ttl = tk.IntVar(value=0)  # 0 = no expiry
        
        # Setup GUI
        self.setup_gui()
        
        # Check for RSA keys, generate if missing
        self.check_rsa_keys()
    
    def setup_gui(self):
        # Title Frame
        title_frame = tk.Frame(self.root, bg='#2c3e50')
        title_frame.pack(fill=tk.X, padx=10, pady=5)
        
        title_label = tk.Label(title_frame, text="🔐 SecureVault", 
                               font=("Arial", 20, "bold"), bg='#2c3e50', fg='white')
        title_label.pack()
        
        subtitle_label = tk.Label(title_frame, text="File Encryption with Digital Signatures",
                                  font=("Arial", 10), bg='#2c3e50', fg='#ecf0f1')
        subtitle_label.pack()
        
        # Separator
        ttk.Separator(self.root, orient='horizontal').pack(fill=tk.X, padx=10, pady=5)
        
        # Create Notebook (Tabs)
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        # Tab 1: Encryption/Decryption
        self.encrypt_tab = ttk.Frame(notebook)
        notebook.add(self.encrypt_tab, text="🔒 Encrypt/Decrypt")
        self.setup_encrypt_tab()
        
        # Tab 2: Digital Signatures
        self.signature_tab = ttk.Frame(notebook)
        notebook.add(self.signature_tab, text="✍️ Digital Signatures")
        self.setup_signature_tab()
        
        # Tab 3: Key Management
        self.keys_tab = ttk.Frame(notebook)
        notebook.add(self.keys_tab, text="🔑 Key Management")
        self.setup_keys_tab()
        
        # Log Frame (shared across tabs)
        log_frame = ttk.LabelFrame(self.root, text="Status Log", padding=5)
        log_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        self.log_text = scrolledtext.ScrolledText(log_frame, height=10, width=70)
        self.log_text.pack(fill=tk.BOTH, expand=True)
        
        # Status Bar
        self.status_bar = ttk.Label(self.root, text="Ready", relief=tk.SUNKEN, anchor=tk.W)
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)
    
    def setup_encrypt_tab(self):
        # File Selection Frame
        file_frame = ttk.LabelFrame(self.encrypt_tab, text="File Selection", padding=10)
        file_frame.pack(fill=tk.X, padx=10, pady=5)
        
        # Input File
        input_frame = ttk.Frame(file_frame)
        input_frame.pack(fill=tk.X, pady=5)
        
        ttk.Label(input_frame, text="Input File:").pack(side=tk.LEFT, padx=5)
        ttk.Entry(input_frame, textvariable=self.input_file, width=50).pack(side=tk.LEFT, padx=5, fill=tk.X, expand=True)
        ttk.Button(input_frame, text="Browse", command=self.browse_input).pack(side=tk.LEFT, padx=5)
        
        # Output File
        output_frame = ttk.Frame(file_frame)
        output_frame.pack(fill=tk.X, pady=5)
        
        ttk.Label(output_frame, text="Output File:").pack(side=tk.LEFT, padx=5)
        ttk.Entry(output_frame, textvariable=self.output_file, width=50).pack(side=tk.LEFT, padx=5, fill=tk.X, expand=True)
        ttk.Button(output_frame, text="Browse", command=self.browse_output).pack(side=tk.LEFT, padx=5)
        
        # Algorithm Selection Frame
        algo_frame = ttk.LabelFrame(self.encrypt_tab, text="Encryption Settings", padding=10)
        algo_frame.pack(fill=tk.X, padx=10, pady=5)
        
        # Algorithm Choice
        algo_choice_frame = ttk.Frame(algo_frame)
        algo_choice_frame.pack(fill=tk.X, pady=5)
        
        ttk.Label(algo_choice_frame, text="Algorithm:").pack(side=tk.LEFT, padx=5)
        algo_combo = ttk.Combobox(algo_choice_frame, textvariable=self.algorithm, 
                                  values=["AES-256-GCM", "ChaCha20-Poly1305", "RSA Hybrid (2048-bit)", "Fernet (Password)", "Fernet (Key File)"],
                                  state="readonly", width=25)
        algo_combo.pack(side=tk.LEFT, padx=5)
        algo_combo.bind('<<ComboboxSelected>>', self.on_algorithm_change)
        
        # Password Frame (for AES and ChaCha20)
        self.password_frame = ttk.Frame(algo_frame)
        self.password_frame.pack(fill=tk.X, pady=5)
        
        ttk.Label(self.password_frame, text="Password:").pack(side=tk.LEFT, padx=5)
        ttk.Entry(self.password_frame, textvariable=self.password, show="*", width=40).pack(side=tk.LEFT, padx=5, fill=tk.X, expand=True)
        ttk.Label(self.password_frame, text="(min 12 chars)", foreground="gray").pack(side=tk.LEFT, padx=5)
        
        # RSA Frame (initially hidden)
        self.rsa_frame = ttk.Frame(algo_frame)
        
        rsa_password_frame = ttk.Frame(self.rsa_frame)
        rsa_password_frame.pack(fill=tk.X, pady=5)
        ttk.Label(rsa_password_frame, text="RSA Private Key Password:").pack(side=tk.LEFT, padx=5)
        ttk.Entry(rsa_password_frame, textvariable=self.rsa_key_password, show="*", width=30).pack(side=tk.LEFT, padx=5, fill=tk.X, expand=True)
        ttk.Label(rsa_password_frame, text="(required for decryption)", foreground="gray").pack(side=tk.LEFT, padx=5)
        
        key_info_frame = ttk.Frame(self.rsa_frame)
        key_info_frame.pack(fill=tk.X, pady=5)
        ttk.Label(key_info_frame, text="Keys location: 'keys/' folder", foreground="blue").pack(side=tk.LEFT, padx=5)
        ttk.Button(key_info_frame, text="Regenerate Keys", command=self.regenerate_rsa_keys).pack(side=tk.RIGHT, padx=5)
        
        # Fernet Key File Frame (initially hidden)
        self.fernet_frame = ttk.Frame(algo_frame)

        fernet_key_frame = ttk.Frame(self.fernet_frame)
        fernet_key_frame.pack(fill=tk.X, pady=5)
        ttk.Label(fernet_key_frame, text="Fernet Key File:").pack(side=tk.LEFT, padx=5)
        ttk.Entry(fernet_key_frame, textvariable=self.fernet_key_file, width=40).pack(side=tk.LEFT, padx=5, fill=tk.X, expand=True)
        ttk.Button(fernet_key_frame, text="Browse", command=self.browse_fernet_key).pack(side=tk.LEFT, padx=5)
        ttk.Button(fernet_key_frame, text="Generate New Key", command=self.generate_fernet_key).pack(side=tk.LEFT, padx=5)

        fernet_ttl_frame = ttk.Frame(self.fernet_frame)
        fernet_ttl_frame.pack(fill=tk.X, pady=5)
        ttk.Label(fernet_ttl_frame, text="TTL (seconds, 0=no expiry):").pack(side=tk.LEFT, padx=5)
        ttk.Entry(fernet_ttl_frame, textvariable=self.fernet_ttl, width=10).pack(side=tk.LEFT, padx=5)
        ttk.Label(fernet_ttl_frame, text="(Time-to-live for token)", foreground="gray").pack(side=tk.LEFT, padx=5)

        # Mode Selection (Encrypt/Decrypt)
        mode_frame = ttk.LabelFrame(self.encrypt_tab, text="Operation", padding=10)
        mode_frame.pack(fill=tk.X, padx=10, pady=5)
        
        ttk.Radiobutton(mode_frame, text="🔒 Encrypt", variable=self.mode, value="encrypt", 
                        command=self.on_mode_change).pack(side=tk.LEFT, padx=20)
        ttk.Radiobutton(mode_frame, text="🔓 Decrypt", variable=self.mode, value="decrypt",
                        command=self.on_mode_change).pack(side=tk.LEFT, padx=20)
        
        # Digital Signature Option (for encryption)
        self.signature_frame = ttk.LabelFrame(self.encrypt_tab, text="Digital Signature (Optional)", padding=10)
        self.signature_frame.pack(fill=tk.X, padx=10, pady=5)
        
        self.sign_encrypted = tk.BooleanVar(value=False)
        ttk.Checkbutton(self.signature_frame, text="Sign encrypted file (requires RSA keys)", 
                       variable=self.sign_encrypted).pack(anchor=tk.W, pady=5)
        
        # Action Buttons
        button_frame = ttk.Frame(self.encrypt_tab)
        button_frame.pack(fill=tk.X, padx=10, pady=10)
        
        self.action_button = ttk.Button(button_frame, text="🔒 Encrypt File", 
                                        command=self.process_file, style="Accent.TButton")
        self.action_button.pack(side=tk.LEFT, padx=5, fill=tk.X, expand=True)
        
        ttk.Button(button_frame, text="Clear", command=self.clear_fields).pack(side=tk.LEFT, padx=5)
        
        # Configure styles
        style = ttk.Style()
        style.configure("Accent.TButton", foreground="green")
        
        # Initial setup
        self.on_algorithm_change()
        self.on_mode_change()
    
    def setup_signature_tab(self):
        # Verify Signature Frame
        verify_frame = ttk.LabelFrame(self.signature_tab, text="Verify Digital Signature", padding=10)
        verify_frame.pack(fill=tk.X, padx=10, pady=5)
        
        # File to verify
        file_frame = ttk.Frame(verify_frame)
        file_frame.pack(fill=tk.X, pady=5)
        ttk.Label(file_frame, text="File to Verify:").pack(side=tk.LEFT, padx=5)
        self.verify_file = tk.StringVar()
        ttk.Entry(file_frame, textvariable=self.verify_file, width=50).pack(side=tk.LEFT, padx=5, fill=tk.X, expand=True)
        ttk.Button(file_frame, text="Browse", command=self.browse_verify_file).pack(side=tk.LEFT, padx=5)
        
        # Signature file
        sig_frame = ttk.Frame(verify_frame)
        sig_frame.pack(fill=tk.X, pady=5)
        ttk.Label(sig_frame, text="Signature File:").pack(side=tk.LEFT, padx=5)
        self.verify_signature = tk.StringVar()
        ttk.Entry(sig_frame, textvariable=self.verify_signature, width=50).pack(side=tk.LEFT, padx=5, fill=tk.X, expand=True)
        ttk.Button(sig_frame, text="Browse", command=self.browse_signature_file).pack(side=tk.LEFT, padx=5)
        
        # Public key
        key_frame = ttk.Frame(verify_frame)
        key_frame.pack(fill=tk.X, pady=5)
        ttk.Label(key_frame, text="Public Key:").pack(side=tk.LEFT, padx=5)
        self.verify_public_key = tk.StringVar(value="keys/rsa_2048_public.pem")
        ttk.Entry(key_frame, textvariable=self.verify_public_key, width=50).pack(side=tk.LEFT, padx=5, fill=tk.X, expand=True)
        ttk.Button(key_frame, text="Browse", command=self.browse_public_key).pack(side=tk.LEFT, padx=5)
        
        # Verify button
        ttk.Button(verify_frame, text="🔍 Verify Signature", command=self.verify_signature_gui,
                  style="Accent.TButton").pack(pady=10)
        
        # Results frame
        results_frame = ttk.LabelFrame(self.signature_tab, text="Verification Results", padding=10)
        results_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        self.verification_result = tk.Text(results_frame, height=8, width=70)
        self.verification_result.pack(fill=tk.BOTH, expand=True)
    
    def setup_keys_tab(self):
        # Key Management Frame
        key_frame = ttk.LabelFrame(self.keys_tab, text="RSA Key Management", padding=10)
        key_frame.pack(fill=tk.X, padx=10, pady=5)
        
        # Key generation
        gen_frame = ttk.Frame(key_frame)
        gen_frame.pack(fill=tk.X, pady=10)
        
        ttk.Label(gen_frame, text="Generate New RSA Keypair:").pack(side=tk.LEFT, padx=5)
        self.key_size = tk.StringVar(value="2048")
        ttk.Combobox(gen_frame, textvariable=self.key_size, values=["2048", "4096"], 
                    state="readonly", width=8).pack(side=tk.LEFT, padx=5)
        
        ttk.Label(gen_frame, text="Password:").pack(side=tk.LEFT, padx=5)
        self.new_key_password = tk.StringVar()
        ttk.Entry(gen_frame, textvariable=self.new_key_password, show="*", width=20).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(gen_frame, text="Generate Keys", command=self.generate_new_keys).pack(side=tk.LEFT, padx=10)
        
        # Key info display
        info_frame = ttk.LabelFrame(self.keys_tab, text="Current Keys", padding=10)
        info_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        self.key_info_text = scrolledtext.ScrolledText(info_frame, height=10, width=70)
        self.key_info_text.pack(fill=tk.BOTH, expand=True)
        
        ttk.Button(self.keys_tab, text="Refresh Key Info", command=self.refresh_key_info).pack(pady=5)
        
        # Initial refresh
        self.refresh_key_info()
    
    def browse_input(self):
        filename = filedialog.askopenfilename(title="Select file to encrypt/decrypt")
        if filename:
            self.input_file.set(filename)
            self.auto_output_filename()
    
    def browse_output(self):
        filename = filedialog.asksaveasfilename(title="Save as...")
        if filename:
            self.output_file.set(filename)
    
    def browse_verify_file(self):
        filename = filedialog.askopenfilename(title="Select file to verify")
        if filename:
            self.verify_file.set(filename)
            self.verify_signature.set(filename + ".sig")
    
    def browse_signature_file(self):
        filename = filedialog.askopenfilename(title="Select signature file", filetypes=[("Signature files", "*.sig"), ("All files", "*.*")])
        if filename:
            self.verify_signature.set(filename)
    
    def browse_public_key(self):
        filename = filedialog.askopenfilename(title="Select public key", filetypes=[("PEM files", "*.pem"), ("All files", "*.*")])
        if filename:
            self.verify_public_key.set(filename)
    
    def browse_fernet_key(self):
        filename = filedialog.askopenfilename(title="Select Fernet key file", filetypes=[("Key files", "*.key"), ("All files", "*.*")])
        if filename:
            self.fernet_key_file.set(filename)
    
    def generate_fernet_key(self):
        """Generate a new Fernet key and save to file"""
        save_path = filedialog.asksaveasfilename(
            title="Save Fernet Key", 
            defaultextension=".key",
            filetypes=[("Key files", "*.key"), ("All files", "*.*")]
        )
        if save_path:
            try:
                key = fernet_generate_key(save_path=save_path)
                self.fernet_key_file.set(save_path)
                self.log(f"✓ Fernet key generated and saved to: {save_path}")
                self.log(f"  Key: {key.decode()[:20]}...")
                messagebox.showinfo("Success", f"Fernet key saved to:\n{save_path}\n\nKeep this key secure!")
            except Exception as e:
                self.log(f"✗ Error generating Fernet key: {e}")
                messagebox.showerror("Error", f"Failed to generate key: {e}")
    
    def auto_output_filename(self):
        input_path = self.input_file.get()
        if not input_path:
            return
        
        dir_name = os.path.dirname(input_path)
        base_name = os.path.basename(input_path)
        name, ext = os.path.splitext(base_name)
        
        if self.mode.get() == "encrypt":
            output = os.path.join(dir_name, f"{name}_encrypted.enc")
        else:
            output = os.path.join(dir_name, f"{name}_decrypted{ext}")
        
        self.output_file.set(output)
    
    def on_algorithm_change(self, event=None):
        if self.algorithm.get().startswith("RSA"):
            self.password_frame.pack_forget()
            self.fernet_frame.pack_forget()
            self.rsa_frame.pack(fill=tk.X, pady=5)
        elif self.algorithm.get().startswith("Fernet"):
            self.rsa_frame.pack_forget()
            if "Password" in self.algorithm.get():
                self.password_frame.pack(fill=tk.X, pady=5)
                self.fernet_frame.pack_forget()
            else:
                self.password_frame.pack_forget()
                self.fernet_frame.pack(fill=tk.X, pady=5)
        else:
            self.rsa_frame.pack_forget()
            self.fernet_frame.pack_forget()
            self.password_frame.pack(fill=tk.X, pady=5)
    
    def on_mode_change(self):
        if self.mode.get() == "encrypt":
            self.action_button.config(text="🔒 Encrypt File")
            if hasattr(self, 'status_bar'):
                self.status_bar.config(text="Ready to encrypt")
            self.signature_frame.pack(fill=tk.X, padx=10, pady=5)
        else:
            self.action_button.config(text="🔓 Decrypt File")
            if hasattr(self, 'status_bar'):
                self.status_bar.config(text="Ready to decrypt")
            self.signature_frame.pack_forget()
        
        if self.input_file.get():
            self.auto_output_filename()
    
    def check_rsa_keys(self):
        """Check if RSA keys exist, generate if missing"""
        keys_dir = "keys"
        os.makedirs(keys_dir, exist_ok=True)
        
        priv_path = os.path.join(keys_dir, "rsa_2048_private.pem")
        pub_path = os.path.join(keys_dir, "rsa_2048_public.pem")
        
        if not (os.path.exists(priv_path) and os.path.exists(pub_path)):
            self.log("RSA keys not found. Generating default keys...")
            self.update_status("Generating RSA keys (this may take a moment)...")
            try:
                keys = generate_keypair(key_size=2048, keys_dir="keys", password=None)
                self.log(f"✓ Default RSA keys generated (NOT password protected)")
                self.log(f"  For better security, regenerate with a password in Key Management tab")
                self.update_status("RSA keys ready")
            except Exception as e:
                self.log(f"✗ Error generating RSA keys: {e}")
        else:
            self.log(f"✓ RSA keys found in '{keys_dir}/'")
    
    def generate_new_keys(self):
        """Generate new RSA keypair with password"""
        password = self.new_key_password.get()
        key_size = int(self.key_size.get())
        
        if not password:
            if not messagebox.askyesno("Warning", "No password set. Private key will be UNENCRYPTED. Continue?"):
                return
        
        if messagebox.askyesno("Confirm", f"Generate new {key_size}-bit RSA keys? This will overwrite existing keys."):
            self.log(f"Generating {key_size}-bit RSA keys...")
            self.update_status("Generating RSA keys...")
            try:
                keys = generate_keypair(key_size=key_size, keys_dir="keys", password=password if password else None)
                self.log(f"✓ RSA keys generated successfully!")
                self.log(f"  Private key: {keys['private_key_path']}")
                self.log(f"  Public key: {keys['public_key_path']}")
                self.log(f"  Password protected: {keys['password_protected']}")
                self.update_status("RSA keys generated")
                self.refresh_key_info()
                messagebox.showinfo("Success", f"{key_size}-bit RSA keys generated successfully!")
            except Exception as e:
                self.log(f"✗ Error: {e}")
                messagebox.showerror("Error", f"Failed to generate keys: {e}")
    
    def regenerate_rsa_keys(self):
        """Regenerate RSA keypair from encrypt tab"""
        password = self.rsa_key_password.get()
        if not password:
            if not messagebox.askyesno("Warning", "No password set. Private key will be UNENCRYPTED. Continue?"):
                return
        self.generate_new_keys()
    
    def refresh_key_info(self):
        """Display current key information"""
        self.key_info_text.delete(1.0, tk.END)
        keys_dir = "keys"
        
        if os.path.exists(keys_dir):
            for key_file in os.listdir(keys_dir):
                if key_file.endswith(".pem"):
                    path = os.path.join(keys_dir, key_file)
                    size = os.path.getsize(path)
                    self.key_info_text.insert(tk.END, f"📄 {key_file}\n")
                    self.key_info_text.insert(tk.END, f"   Size: {size} bytes\n")
                    self.key_info_text.insert(tk.END, f"   Path: {path}\n\n")
        else:
            self.key_info_text.insert(tk.END, "No keys found. Generate keys using the button above.\n")
    
    def log(self, message):
        """Add message to log window"""
        self.log_text.insert(tk.END, message + "\n")
        self.log_text.see(tk.END)
        self.root.update()
    
    def update_status(self, message):
        """Update status bar"""
        self.status_bar.config(text=message)
        self.root.update()
    
    def clear_fields(self):
        """Clear all input fields"""
        self.input_file.set("")
        self.output_file.set("")
        self.password.set("")
        self.rsa_key_password.set("")
        self.log_text.delete(1.0, tk.END)
        self.update_status("Cleared")
    
    def verify_signature_gui(self):
        """Verify digital signature from signature tab"""
        file_path = self.verify_file.get()
        sig_path = self.verify_signature.get()
        pub_key = self.verify_public_key.get()
        
        if not all([file_path, sig_path, pub_key]):
            messagebox.showerror("Error", "Please select file, signature, and public key")
            return
        
        if not os.path.exists(file_path):
            messagebox.showerror("Error", "File does not exist")
            return
        
        if not os.path.exists(sig_path):
            messagebox.showerror("Error", "Signature file does not exist")
            return
        
        self.verification_result.delete(1.0, tk.END)
        self.verification_result.insert(tk.END, f"Verifying signature...\n\n")
        self.verification_result.insert(tk.END, f"File: {file_path}\n")
        self.verification_result.insert(tk.END, f"Signature: {sig_path}\n")
        self.verification_result.insert(tk.END, f"Public Key: {pub_key}\n\n")
        
        try:
            is_valid = verify_signature(file_path, sig_path, pub_key)
            
            if is_valid:
                self.verification_result.insert(tk.END, "✅ SIGNATURE VALID\n\n")
                self.verification_result.insert(tk.END, "The file is authentic and has not been tampered with.\n")
                self.verification_result.insert(tk.END, "The signature matches the file content.\n")
                self.log(f"✓ Signature verified for {os.path.basename(file_path)}")
                self.update_status("Signature valid")
            else:
                self.verification_result.insert(tk.END, "❌ SIGNATURE INVALID\n\n")
                self.verification_result.insert(tk.END, "The file may have been tampered with or the signature is incorrect.\n")
                self.verification_result.insert(tk.END, "DO NOT TRUST this file!\n")
                self.log(f"✗ Invalid signature for {os.path.basename(file_path)}")
                self.update_status("Signature invalid")
        except Exception as e:
            self.verification_result.insert(tk.END, f"❌ ERROR: {str(e)}\n")
            self.log(f"✗ Verification error: {e}")
    
    def process_file(self):
        """Process file encryption/decryption"""
        if not self.input_file.get():
            messagebox.showerror("Error", "Please select an input file")
            return
        
        if not self.output_file.get():
            messagebox.showerror("Error", "Please select an output file")
            return
        
        if not os.path.exists(self.input_file.get()):
            messagebox.showerror("Error", "Input file does not exist")
            return
        
        # Password validation based on algorithm
        if self.algorithm.get() == "Fernet (Key File)":
            if not self.fernet_key_file.get():
                messagebox.showerror("Error", "Please select a Fernet key file or generate one")
                return
        elif self.algorithm.get().startswith("RSA"):
            if self.mode.get() == "decrypt" and not self.rsa_key_password.get():
                if not messagebox.askyesno("Warning", "RSA private key password not set. Assuming key is unencrypted. Continue?"):
                    return
        else:
            if not self.password.get():
                messagebox.showerror("Error", "Please enter a password")
                return
            if len(self.password.get()) < 8:
                if not messagebox.askyesno("Warning", "Password is very short (<8 chars). Continue anyway?"):
                    return
        
        self.action_button.config(state=tk.DISABLED, text="Processing...")
        thread = threading.Thread(target=self._process_file_worker)
        thread.daemon = True
        thread.start()
    
    def _process_file_worker(self):
        """Worker function for file processing"""
        try:
            input_file = self.input_file.get()
            output_file = self.output_file.get()
            algorithm = self.algorithm.get()
            mode = self.mode.get()
            
            self.log(f"\n{'='*50}")
            self.log(f"Operation: {mode.upper()}")
            self.log(f"Algorithm: {algorithm}")
            self.log(f"Input: {input_file}")
            self.log(f"Output: {output_file}")
            
            if algorithm == "AES-256-GCM":
                password = self.password.get()
                if mode == "encrypt":
                    self.log("Encrypting with AES-256-GCM...")
                    result = aes_encrypt(input_file, output_file, password)
                    self.log(f"✓ Encryption complete!")
                    self.log(f"  Original size: {result['original_size']} bytes")
                    self.log(f"  Encrypted size: {result['encrypted_size']} bytes")
                else:
                    self.log("Decrypting with AES-256-GCM...")
                    result = aes_decrypt(input_file, output_file, password)
                    self.log(f"✓ Decryption complete!")
                    self.log(f"  Decrypted size: {result['decrypted_size']} bytes")
            
            elif algorithm == "ChaCha20-Poly1305":
                password = self.password.get()
                if mode == "encrypt":
                    self.log("Encrypting with ChaCha20-Poly1305...")
                    result = chacha_encrypt(input_file, output_file, password)
                    self.log(f"✓ Encryption complete!")
                    self.log(f"  Original size: {result['original_size']} bytes")
                    self.log(f"  Encrypted size: {result['encrypted_size']} bytes")
                else:
                    self.log("Decrypting with ChaCha20-Poly1305...")
                    result = chacha_decrypt(input_file, output_file, password)
                    self.log(f"✓ Decryption complete!")
                    self.log(f"  Decrypted size: {result['decrypted_size']} bytes")
            
            elif algorithm.startswith("RSA"):
                keys_dir = "keys"
                if mode == "encrypt":
                    pub_key = os.path.join(keys_dir, "rsa_2048_public.pem")
                    self.log("Encrypting with RSA-OAEP + AES-256-GCM...")
                    result = rsa_encrypt(input_file, output_file, pub_key)
                    self.log(f"✓ Encryption complete!")
                    self.log(f"  Original size: {result['original_size']} bytes")
                    self.log(f"  Encrypted size: {result['encrypted_size']} bytes")
                    
                    if hasattr(self, 'sign_encrypted') and self.sign_encrypted.get():
                        self.log("\nSigning encrypted file...")
                        priv_key = os.path.join(keys_dir, "rsa_2048_private.pem")
                        password = self.rsa_key_password.get() or None
                        sig_path = sign_file(output_file, priv_key, password)
                        self.log(f"✓ Signature created: {sig_path}")
                else:
                    priv_key = os.path.join(keys_dir, "rsa_2048_private.pem")
                    password = self.rsa_key_password.get() or None
                    self.log("Decrypting with RSA-OAEP + AES-256-GCM...")
                    result = rsa_decrypt(input_file, output_file, priv_key, password)
                    self.log(f"✓ Decryption complete!")
                    self.log(f"  Decrypted size: {result['decrypted_size']} bytes")
            
            elif algorithm == "Fernet (Password)":
                password = self.password.get()
                ttl = self.fernet_ttl.get() if self.fernet_ttl.get() > 0 else None
                
                if mode == "encrypt":
                    self.log("Encrypting with Fernet (Password mode)...")
                    self.log(f"  TTL: {ttl if ttl else 'No expiry'}")
                    result = fernet_encrypt(input_file, output_file, password, ttl=ttl)
                    self.log(f"✓ Encryption complete!")
                    self.log(f"  Original size: {result['original_size']} bytes")
                    self.log(f"  Encrypted size: {result['encrypted_size']} bytes")
                else:
                    self.log("Decrypting with Fernet (Password mode)...")
                    result = fernet_decrypt(input_file, output_file, password)
                    self.log(f"✓ Decryption complete!")
                    self.log(f"  Decrypted size: {result['decrypted_size']} bytes")
            
            elif algorithm == "Fernet (Key File)":
                key_file = self.fernet_key_file.get()
                if not key_file:
                    raise ValueError("Please select a Fernet key file or generate one")
                if not os.path.exists(key_file):
                    raise ValueError(f"Key file not found: {key_file}")
                
                key = fernet_load_key(key_file)
                ttl = self.fernet_ttl.get() if self.fernet_ttl.get() > 0 else None
                
                if mode == "encrypt":
                    self.log("Encrypting with Fernet (Key File mode)...")
                    self.log(f"  Key file: {key_file}")
                    self.log(f"  TTL: {ttl if ttl else 'No expiry'}")
                    result = fernet_encrypt_with_key(input_file, output_file, key, ttl=ttl)
                    self.log(f"✓ Encryption complete!")
                    self.log(f"  Original size: {result['original_size']} bytes")
                    self.log(f"  Encrypted size: {result['encrypted_size']} bytes")
                else:
                    self.log("Decrypting with Fernet (Key File mode)...")
                    result = fernet_decrypt_with_key(input_file, output_file, key)
                    self.log(f"✓ Decryption complete!")
                    self.log(f"  Decrypted size: {result['decrypted_size']} bytes")
            
            self.log(f"{'='*50}\n")
            self.update_status(f"{mode.capitalize()}ion complete!")
            messagebox.showinfo("Success", f"File {mode}ed successfully!")
            
        except ValueError as e:
            self.log(f"✗ Error: {e}")
            self.update_status("Error - wrong password or corrupted file")
            messagebox.showerror("Error", str(e))
        except Exception as e:
            self.log(f"✗ Unexpected error: {e}")
            self.update_status("Error occurred")
            messagebox.showerror("Error", f"An error occurred: {e}")
        finally:
            self.action_button.config(state=tk.NORMAL)
            if self.mode.get() == "encrypt":
                self.action_button.config(text="🔒 Encrypt File")
            else:
                self.action_button.config(text="🔓 Decrypt File")


def main():
    root = tk.Tk()
    app = SecureVaultGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()