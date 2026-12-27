import customtkinter as ctk
from encryption import create_matrix, encrypt, generate_random_keyword
from decryption import decrypt
from cryptanalysis import analyze_digraph_frequency, recover_key_heuristic

ctk.set_appearance_mode("dark")

BG_MAIN = "#12211C"
BG_CARD = "#1A2E27"
BG_INPUT = "#21352E"
BG_ACTIVE_KEY = "#324B3E"

GOLD = "#DFB758"
GOLD_HOVER = "#C9A145"
BORDER_DIM = "#2E473E"

TEXT_WHITE = "#E6ECE9"
TEXT_MUTED = "#7F968E"

COLOR_IN = "#38BDF8"
BG_IN = "#1A3A4A"
COLOR_OUT = "#10B981"
BG_OUT = "#134232"
BG_PATH = "#243D37"


class PlayfairCipherGUI(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("Playfair Cipher & Cryptanalysis Tool")
        self.geometry("980x700")
        self.resizable(False, False)
        self.configure(fg_color=BG_MAIN)

        self.mode = "ENCRYPTION"
        self.matrix_2d = []
        self.kw_unique_set = set()
        self.trace_steps = []
        self.pair_chips = []
        self.anim_job = None

        self.build_ui()
        self.update_matrix()

    def build_ui(self):
        header = ctk.CTkFrame(self, fg_color="#172923", height=36, corner_radius=0)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)

        dots_frame = ctk.CTkFrame(header, fg_color="transparent")
        dots_frame.pack(side="left", padx=15)
        for color in ["#5A7068", "#435750", "#435750"]:
            dot = ctk.CTkFrame(dots_frame, width=10, height=10, corner_radius=5, fg_color=color)
            dot.pack(side="left", padx=3)

        title_lbl = ctk.CTkLabel(
            header, text="Playfair Cipher & Cryptanalysis Tool",
            font=("Segoe UI", 13, "bold"), text_color=GOLD
        )
        title_lbl.place(relx=0.5, rely=0.5, anchor="center")

        main_container = ctk.CTkFrame(self, fg_color="transparent")
        main_container.pack(fill="both", expand=True, padx=22, pady=14)

        left_col = ctk.CTkFrame(main_container, fg_color="transparent")
        left_col.pack(side="left", fill="both", expand=False, padx=(0, 12))

        self.right_col = ctk.CTkFrame(main_container, fg_color="transparent")
        self.right_col.pack(side="left", fill="both", expand=True, padx=(12, 0))

        toggle_frame = ctk.CTkFrame(
            left_col, fg_color=BG_CARD, corner_radius=22,
            border_width=1, border_color=BORDER_DIM, height=44
        )
        toggle_frame.pack(fill="x", pady=(0, 12))
        toggle_frame.pack_propagate(False)

        self.btn_encrypt = ctk.CTkButton(
            toggle_frame, text="ENCRYPT", font=("Segoe UI", 11, "bold"),
            corner_radius=18, fg_color=BG_ACTIVE_KEY, text_color=GOLD,
            border_width=1, border_color=GOLD, hover_color=BG_ACTIVE_KEY, width=95,
            command=lambda: self.switch_mode("ENCRYPTION")
        )
        self.btn_encrypt.pack(side="left", fill="both", expand=True, padx=3, pady=4)

        self.btn_decrypt = ctk.CTkButton(
            toggle_frame, text="Decrypt", font=("Segoe UI", 11),
            corner_radius=18, fg_color="transparent", text_color=TEXT_MUTED,
            border_width=0, hover_color=BG_INPUT, width=95,
            command=lambda: self.switch_mode("Decryption")
        )
        self.btn_decrypt.pack(side="left", fill="both", expand=True, padx=3, pady=4)

        self.btn_attack = ctk.CTkButton(
            toggle_frame, text="Cryptanalysis", font=("Segoe UI", 11),
            corner_radius=18, fg_color="transparent", text_color=TEXT_MUTED,
            border_width=0, hover_color=BG_INPUT, width=105,
            command=lambda: self.switch_mode("Cryptanalysis")
        )
        self.btn_attack.pack(side="left", fill="both", expand=True, padx=3, pady=4)

        matrix_card = ctk.CTkFrame(
            left_col, fg_color=BG_CARD, corner_radius=14,
            border_width=1, border_color=BORDER_DIM
        )
        matrix_card.pack(fill="both", expand=True)

        self.lbl_matrix_title = ctk.CTkLabel(
            matrix_card, text="5x5 CIPHER MATRIX",
            font=("Consolas", 14, "bold"), text_color=TEXT_WHITE
        )
        self.lbl_matrix_title.pack(anchor="w", padx=18, pady=(14, 0))

        self.lbl_matrix_sub = ctk.CTkLabel(
            matrix_card, text="KEYWORD: PLAYFAIR (I/J MERGED)",
            font=("Consolas", 11), text_color=TEXT_MUTED
        )
        self.lbl_matrix_sub.pack(anchor="w", padx=18, pady=(2, 8))

        grid_frame = ctk.CTkFrame(matrix_card, fg_color="transparent")
        grid_frame.pack(padx=16, pady=(2, 8), expand=True)

        self.matrix_cells = []
        for r in range(5):
            row_cells = []
            for c in range(5):
                cell_border = ctk.CTkFrame(
                    grid_frame, fg_color=BORDER_DIM,
                    corner_radius=11, width=56, height=56
                )
                cell_border.grid(row=r, column=c, padx=4, pady=4)
                cell_border.pack_propagate(False)

                inner_lbl = ctk.CTkLabel(
                    cell_border, text="", corner_radius=9,
                    font=("Consolas", 15, "bold"),
                    fg_color=BG_INPUT, text_color=TEXT_WHITE
                )
                inner_lbl.pack(fill="both", expand=True, padx=2, pady=2)
                row_cells.append((cell_border, inner_lbl))
            self.matrix_cells.append(row_cells)

        legend_frame = ctk.CTkFrame(matrix_card, fg_color=BG_INPUT, corner_radius=8)
        legend_frame.pack(fill="x", padx=16, pady=(0, 14))

        self.lbl_rule_info = ctk.CTkLabel(
            legend_frame,
            text="IN (CYAN)  |  OUT (GREEN)  |  [CLICK ANY PAIR]",
            font=("Consolas", 10, "bold"), text_color=TEXT_MUTED
        )
        self.lbl_rule_info.pack(pady=6)

        self.cipher_view = ctk.CTkFrame(self.right_col, fg_color="transparent")
        self.cipher_view.pack(fill="both", expand=True)

        input_card = ctk.CTkFrame(
            self.cipher_view, fg_color=BG_CARD, corner_radius=14,
            border_width=1, border_color=BORDER_DIM
        )
        input_card.pack(fill="x")

        self.lbl_input_title = ctk.CTkLabel(
            input_card, text="ENTER THE PLAIN TEXT",
            font=("Consolas", 12, "bold"), text_color=TEXT_WHITE
        )
        self.lbl_input_title.pack(anchor="w", padx=18, pady=(14, 6))

        plain_box = ctk.CTkFrame(
            input_card, fg_color=BG_INPUT, corner_radius=10,
            border_width=1, border_color=BORDER_DIM
        )
        plain_box.pack(fill="x", padx=18, pady=(0, 12))

        self.entry_plaintext = ctk.CTkEntry(
            plain_box, border_width=0, fg_color="transparent",
            font=("Consolas", 15, "bold"), text_color=TEXT_WHITE,
            placeholder_text="TYPE YOUR TEXT HERE..."
        )
        self.entry_plaintext.insert(0, "BALLOON")
        self.entry_plaintext.pack(fill="x", padx=10, pady=(6, 0))
        self.entry_plaintext.bind("<KeyRelease>", self.update_char_count)

        self.lbl_char_count = ctk.CTkLabel(
            plain_box, text="7 CHARACTERS - NO SPACES",
            font=("Consolas", 10), text_color=TEXT_MUTED
        )
        self.lbl_char_count.pack(anchor="w", padx=14, pady=(0, 6))

        kw_header = ctk.CTkFrame(input_card, fg_color="transparent")
        kw_header.pack(fill="x", padx=18, pady=(2, 6))

        ctk.CTkLabel(
            kw_header, text="ENTER OR GENERATE KEYWORD",
            font=("Consolas", 12, "bold"), text_color=TEXT_WHITE
        ).pack(side="left")

        self.btn_random_kw = ctk.CTkButton(
            kw_header, text="RANDOM KEY", width=105, height=24,
            corner_radius=6, fg_color=BG_INPUT, hover_color=BG_ACTIVE_KEY,
            border_width=1, border_color=GOLD,
            font=("Consolas", 10, "bold"), text_color=GOLD,
            command=self.set_random_keyword
        )
        self.btn_random_kw.pack(side="right")

        self.entry_keyword = ctk.CTkEntry(
            input_card, height=40, corner_radius=10,
            fg_color=BG_INPUT, border_width=1, border_color=GOLD,
            font=("Consolas", 15, "bold"), text_color=TEXT_WHITE
        )
        self.entry_keyword.insert(0, "PLAYFAIR")
        self.entry_keyword.pack(fill="x", padx=18, pady=(0, 16))
        self.entry_keyword.bind("<KeyRelease>", self.update_matrix)

        self.btn_start = ctk.CTkButton(
            self.cipher_view, text="START ENCRYPTION", height=40,
            corner_radius=10, fg_color=GOLD, hover_color=GOLD_HOVER,
            text_color=BG_MAIN, font=("Consolas", 13, "bold"),
            command=self.run_process
        )
        self.btn_start.pack(fill="x", pady=12)

        pairs_card = ctk.CTkFrame(
            self.cipher_view, fg_color=BG_CARD, corner_radius=14,
            border_width=1, border_color=BORDER_DIM
        )
        pairs_card.pack(fill="x", pady=(0, 14))

        pairs_header = ctk.CTkFrame(pairs_card, fg_color="transparent")
        pairs_header.pack(fill="x", padx=18, pady=(12, 6))

        ctk.CTkLabel(
            pairs_header, text="PAIRS FOR THE TEXT (CLICK TO TRACE)",
            font=("Consolas", 12, "bold"), text_color=TEXT_WHITE
        ).pack(side="left")

        self.btn_show_kw = ctk.CTkButton(
            pairs_header, text="SHOW KEYWORD", width=105, height=22,
            corner_radius=6, fg_color=BG_INPUT, hover_color=BG_ACTIVE_KEY,
            border_width=1, border_color=BORDER_DIM,
            font=("Consolas", 10, "bold"), text_color=GOLD,
            command=self.clear_trace_selection
        )
        self.btn_show_kw.pack(side="right")

        self.pairs_container = ctk.CTkScrollableFrame(
            pairs_card, fg_color="transparent", height=44,
            orientation="horizontal", scrollbar_button_color=BORDER_DIM,
            scrollbar_button_hover_color=GOLD
        )
        self.pairs_container.pack(fill="x", padx=18, pady=(0, 12))

        output_card = ctk.CTkFrame(
            self.cipher_view, fg_color=BG_CARD, corner_radius=14,
            border_width=1, border_color=GOLD
        )
        output_card.pack(fill="both", expand=True)

        out_left = ctk.CTkFrame(output_card, fg_color="transparent")
        out_left.pack(side="left", fill="both", expand=True, padx=18, pady=12)

        self.lbl_output_title = ctk.CTkLabel(
            out_left, text="CIPHER TEXT (OUTPUT)",
            font=("Consolas", 11, "bold"), text_color=GOLD
        )
        self.lbl_output_title.pack(anchor="w")

        self.lbl_output_text = ctk.CTkLabel(
            out_left, text="PRESS START TO RUN...",
            font=("Consolas", 13, "bold"), text_color=TEXT_WHITE,
            wraplength=410, justify="left"
        )
        self.lbl_output_text.pack(anchor="w", pady=(4, 0))

        self.btn_copy = ctk.CTkButton(
            output_card, text="COPY", width=85, height=36,
            corner_radius=8, fg_color=GOLD, hover_color=GOLD_HOVER,
            text_color=BG_MAIN, font=("Consolas", 12, "bold"),
            command=self.copy_output
        )
        self.btn_copy.pack(side="right", padx=18)

        self.attack_view = ctk.CTkFrame(self.right_col, fg_color="transparent")

        atk_in_card = ctk.CTkFrame(
            self.attack_view, fg_color=BG_CARD, corner_radius=14,
            border_width=1, border_color=BORDER_DIM
        )
        atk_in_card.pack(fill="x")

        atk_hdr = ctk.CTkFrame(atk_in_card, fg_color="transparent")
        atk_hdr.pack(fill="x", padx=18, pady=(10, 6))

        ctk.CTkLabel(
            atk_hdr, text="CIPHERTEXT FOR ANALYSIS",
            font=("Consolas", 12, "bold"), text_color=TEXT_WHITE
        ).pack(side="left")

        ctk.CTkButton(
            atk_hdr, text="USE LAST ENCRYPTED", width=140, height=24,
            corner_radius=6, fg_color=BG_INPUT, hover_color=BG_ACTIVE_KEY,
            border_width=1, border_color=GOLD,
            font=("Consolas", 10, "bold"), text_color=GOLD,
            command=self.pull_last_cipher
        ).pack(side="right")

        self.txt_attack_cipher = ctk.CTkTextbox(
            atk_in_card, height=70, corner_radius=10,
            fg_color=BG_INPUT, border_width=1, border_color=BORDER_DIM,
            font=("Consolas", 12, "bold"), text_color=TEXT_WHITE
        )
        self.txt_attack_cipher.pack(fill="x", padx=18, pady=(0, 10))

        atk_btns = ctk.CTkFrame(self.attack_view, fg_color="transparent")
        atk_btns.pack(fill="x", pady=8)

        self.btn_freq = ctk.CTkButton(
            atk_btns, text="1. DIGRAPH FREQUENCY", height=36,
            corner_radius=10, fg_color=BG_ACTIVE_KEY, hover_color=BG_INPUT,
            border_width=1, border_color=GOLD,
            text_color=GOLD, font=("Consolas", 12, "bold"),
            command=self.run_frequency_analysis
        )
        self.btn_freq.pack(side="left", fill="x", expand=True, padx=(0, 6))

        self.btn_recover = ctk.CTkButton(
            atk_btns, text="2. RECOVER KEY (HEURISTIC)", height=36,
            corner_radius=10, fg_color=GOLD, hover_color=GOLD_HOVER,
            text_color=BG_MAIN, font=("Consolas", 12, "bold"),
            command=self.run_key_recovery
        )
        self.btn_recover.pack(side="left", fill="x", expand=True, padx=(6, 0))

        freq_card = ctk.CTkFrame(
            self.attack_view, fg_color=BG_CARD, corner_radius=14,
            border_width=1, border_color=BORDER_DIM
        )
        freq_card.pack(fill="x", pady=(0, 10))

        freq_hdr = ctk.CTkFrame(freq_card, fg_color="transparent")
        freq_hdr.pack(fill="x", padx=18, pady=(8, 4))

        ctk.CTkLabel(
            freq_hdr, text="DIGRAPH FREQUENCY ANALYSIS (CIPHER vs ENGLISH)",
            font=("Consolas", 11, "bold"), text_color=GOLD
        ).pack(side="left")

        self.lbl_total_pairs = ctk.CTkLabel(
            freq_hdr, text="TOTAL PAIRS: 0",
            font=("Consolas", 11, "bold"), text_color=TEXT_MUTED
        )
        self.lbl_total_pairs.pack(side="right")

        self.freq_table_frame = ctk.CTkFrame(freq_card, fg_color=BG_INPUT, corner_radius=8)
        self.freq_table_frame.pack(fill="x", padx=18, pady=(0, 10))

        headers = ["CIPHER PAIR", "COUNT", "CIPHER %", "ENG PAIR", "ENG %"]
        for col, text in enumerate(headers):
            self.freq_table_frame.grid_columnconfigure(col, weight=1)
            lbl = ctk.CTkLabel(
                self.freq_table_frame, text=text,
                font=("Consolas", 10, "bold"),
                text_color=GOLD if col < 3 else COLOR_OUT
            )
            lbl.grid(row=0, column=col, pady=(4, 2), padx=4, sticky="ew")

        self.freq_rows = []
        for r in range(1, 7):
            row_labels = []
            for c in range(5):
                lbl = ctk.CTkLabel(
                    self.freq_table_frame, text="--",
                    font=("Consolas", 11, "bold"),
                    text_color=TEXT_WHITE if c < 3 else TEXT_MUTED
                )
                lbl.grid(row=r, column=c, pady=1, padx=4, sticky="ew")
                row_labels.append(lbl)
            self.freq_rows.append(row_labels)

        rec_card = ctk.CTkFrame(
            self.attack_view, fg_color=BG_CARD, corner_radius=14,
            border_width=1, border_color=GOLD
        )
        rec_card.pack(fill="both", expand=True)

        ctk.CTkLabel(
            rec_card, text="RECOVERED DECRYPTED PLAINTEXT",
            font=("Consolas", 11, "bold"), text_color=GOLD
        ).pack(anchor="w", padx=18, pady=(8, 4))

        self.txt_recovered_plain = ctk.CTkTextbox(
            rec_card, height=130, corner_radius=8,
            fg_color=BG_INPUT, border_width=0,
            font=("Consolas", 12, "bold"), text_color=COLOR_OUT
        )
        self.txt_recovered_plain.pack(fill="both", expand=True, padx=18, pady=(0, 10))

    def set_random_keyword(self):
        kw = generate_random_keyword()
        self.entry_keyword.delete(0, "end")
        self.entry_keyword.insert(0, kw)
        self.update_matrix()

    def update_matrix(self, event=None):
        if self.anim_job:
            self.after_cancel(self.anim_job)

        self.matrix_2d, self.kw_unique_set, clean_kw = create_matrix(self.entry_keyword.get())
        display_kw = clean_kw if clean_kw else "NONE"
        self.lbl_matrix_title.configure(text="5x5 CIPHER MATRIX")
        self.lbl_matrix_sub.configure(text=f"KEYWORD: {display_kw} (I/J MERGED)")
        self.reset_matrix_colors(show_keyword=True)

    def reset_matrix_colors(self, show_keyword=True):
        for r in range(5):
            for c in range(5):
                ch = self.matrix_2d[r][c]
                is_kw = (ch in self.kw_unique_set) and show_keyword
                display_char = "I/J" if ch == "I" else ch

                border_frame, inner_lbl = self.matrix_cells[r][c]
                border_frame.configure(fg_color=GOLD if is_kw else BORDER_DIM)
                inner_lbl.configure(
                    text=display_char,
                    fg_color=BG_ACTIVE_KEY if is_kw else BG_INPUT,
                    text_color=GOLD if is_kw else TEXT_WHITE
                )

    def clear_trace_selection(self):
        if self.anim_job:
            self.after_cancel(self.anim_job)
            self.anim_job = None

        for chip in self.pair_chips:
            chip.configure(fg_color=BG_INPUT, border_color=BORDER_DIM, text_color=TEXT_WHITE)

        self.reset_matrix_colors(show_keyword=True)
        self.lbl_rule_info.configure(
            text="IN (CYAN)  |  OUT (GREEN)  |  [CLICK ANY PAIR]",
            text_color=TEXT_MUTED
        )

    def render_pairs(self, steps):
        for widget in self.pairs_container.winfo_children():
            widget.destroy()
        self.pair_chips = []

        for i, step in enumerate(steps):
            btn = ctk.CTkButton(
                self.pairs_container, text=step["in_pair"], width=42, height=30,
                corner_radius=6, fg_color=BG_INPUT, hover_color=BG_ACTIVE_KEY,
                border_width=1, border_color=BORDER_DIM,
                font=("Consolas", 13, "bold"), text_color=TEXT_WHITE,
                command=lambda idx=i: self.manual_highlight(idx)
            )
            btn.pack(side="left")
            self.pair_chips.append(btn)

            if i < len(steps) - 1:
                dot = ctk.CTkLabel(
                    self.pairs_container, text=">",
                    font=("Consolas", 13, "bold"), text_color=TEXT_MUTED
                )
                dot.pack(side="left", padx=4)

    def highlight_step(self, idx):
        if idx >= len(self.trace_steps):
            return

        step = self.trace_steps[idx]
        self.reset_matrix_colors(show_keyword=False)

        for i, chip in enumerate(self.pair_chips):
            if i == idx:
                chip.configure(fg_color=BG_ACTIVE_KEY, border_color=GOLD, text_color=GOLD)
            else:
                chip.configure(fg_color=BG_INPUT, border_color=BORDER_DIM, text_color=TEXT_WHITE)

        for (r, c) in step["path_coords"]:
            _, inner_lbl = self.matrix_cells[r][c]
            inner_lbl.configure(fg_color=BG_PATH)

        for (r, c) in step["in_coords"]:
            border_frame, inner_lbl = self.matrix_cells[r][c]
            border_frame.configure(fg_color=COLOR_IN)
            inner_lbl.configure(fg_color=BG_IN, text_color=COLOR_IN)

        for (r, c) in step["out_coords"]:
            border_frame, inner_lbl = self.matrix_cells[r][c]
            border_frame.configure(fg_color=COLOR_OUT)
            inner_lbl.configure(fg_color=BG_OUT, text_color=COLOR_OUT)

        self.lbl_rule_info.configure(
            text=f"{step['in_pair']} -> {step['out_pair']}  |  {step['rule']}",
            text_color=GOLD
        )

    def manual_highlight(self, idx):
        if self.anim_job:
            self.after_cancel(self.anim_job)
            self.anim_job = None
        self.highlight_step(idx)

    def animate_steps(self, idx=0):
        if idx < len(self.trace_steps):
            self.highlight_step(idx)
            self.anim_job = self.after(1400, lambda: self.animate_steps(idx + 1))
        else:
            self.anim_job = None

    def run_process(self):
        if self.anim_job:
            self.after_cancel(self.anim_job)

        text = self.entry_plaintext.get()
        keyword = self.entry_keyword.get()

        if self.mode == "ENCRYPTION":
            output_text, self.trace_steps = encrypt(text, keyword)
        else:
            output_text, self.trace_steps = decrypt(text, keyword)

        if not self.trace_steps:
            self.lbl_output_text.configure(text="PLEASE ENTER VALID LETTERS")
            return

        self.render_pairs(self.trace_steps)
        self.lbl_output_text.configure(text=output_text)
        self.animate_steps(0)

    def pull_last_cipher(self):
        last_out = self.lbl_output_text.cget("text")
        if "PRESS START" not in last_out and "PLEASE ENTER" not in last_out:
            self.txt_attack_cipher.delete("1.0", "end")
            self.txt_attack_cipher.insert("1.0", last_out)
            self.run_frequency_analysis()

    def run_frequency_analysis(self):
        cipher = self.txt_attack_cipher.get("1.0", "end").strip()
        if not cipher:
            self.lbl_total_pairs.configure(text="ENTER CIPHERTEXT FIRST")
            return

        total_pairs, top_cipher, eng_top = analyze_digraph_frequency(cipher)
        self.lbl_total_pairs.configure(text=f"TOTAL PAIRS: {total_pairs}")

        for i in range(6):
            row = self.freq_rows[i]
            if i < len(top_cipher):
                c_pair, c_cnt, c_pct = top_cipher[i]
                row[0].configure(text=c_pair, text_color=TEXT_WHITE)
                row[1].configure(text=str(c_cnt), text_color=TEXT_WHITE)
                row[2].configure(text=f"{c_pct:.1f}%", text_color=GOLD)
            else:
                row[0].configure(text="--", text_color=TEXT_MUTED)
                row[1].configure(text="--", text_color=TEXT_MUTED)
                row[2].configure(text="--", text_color=TEXT_MUTED)

            if i < len(eng_top):
                e_pair, e_pct = eng_top[i]
                row[3].configure(text=e_pair, text_color=COLOR_OUT)
                row[4].configure(text=f"{e_pct:.2f}%", text_color=COLOR_OUT)
            else:
                row[3].configure(text="--", text_color=TEXT_MUTED)
                row[4].configure(text="--", text_color=TEXT_MUTED)

    def run_key_recovery(self):
        cipher = self.txt_attack_cipher.get("1.0", "end").strip()
        if not cipher:
            self.txt_recovered_plain.delete("1.0", "end")
            self.txt_recovered_plain.insert("1.0", "PLEASE ENTER CIPHERTEXT FIRST.")
            return

        self.btn_recover.configure(text="RECOVERING...", state="disabled")
        self.update()

        rec_matrix, rec_plain, best_score, status_msg = recover_key_heuristic(cipher, iterations=5000, restarts=3)

        self.btn_recover.configure(text="2. RECOVER KEY (HEURISTIC)", state="normal")

        if rec_matrix:
            self.lbl_matrix_title.configure(text="RECOVERED KEY MATRIX")
            self.lbl_matrix_sub.configure(text=f"FITNESS SCORE: {best_score:.1f}")
            for r in range(5):
                for c in range(5):
                    ch = rec_matrix[r][c]
                    display_char = "I/J" if ch == "I" else ch
                    border_frame, inner_lbl = self.matrix_cells[r][c]
                    border_frame.configure(fg_color=COLOR_OUT)
                    inner_lbl.configure(
                        text=display_char, fg_color=BG_OUT, text_color=COLOR_OUT
                    )
            self.lbl_rule_info.configure(text=status_msg, text_color=COLOR_OUT)

            spaced_plain = " ".join(rec_plain[i:i + 2] for i in range(0, len(rec_plain), 2))
            self.txt_recovered_plain.delete("1.0", "end")
            self.txt_recovered_plain.insert("1.0", f"{status_msg}\n\n{spaced_plain}")

    def switch_mode(self, new_mode):
        if self.anim_job:
            self.after_cancel(self.anim_job)

        self.mode = new_mode

        for btn, label in [
            (self.btn_encrypt, "Encrypt"),
            (self.btn_decrypt, "Decrypt"),
            (self.btn_attack, "Cryptanalysis")
        ]:
            btn.configure(
                fg_color="transparent", text_color=TEXT_MUTED,
                border_width=0, font=("Segoe UI", 11), text=label
            )

        if new_mode in ("ENCRYPTION", "Decryption"):
            self.attack_view.pack_forget()
            self.cipher_view.pack(fill="both", expand=True)
            self.update_matrix()
            self.lbl_rule_info.configure(
                text="IN (CYAN)  |  OUT (GREEN)  |  [CLICK ANY PAIR]",
                text_color=TEXT_MUTED
            )

            if new_mode == "ENCRYPTION":
                self.btn_encrypt.configure(
                    fg_color=BG_ACTIVE_KEY, text_color=GOLD, border_width=1,
                    border_color=GOLD, font=("Segoe UI", 11, "bold"), text="ENCRYPT"
                )
                self.lbl_input_title.configure(text="ENTER THE PLAIN TEXT")
                self.lbl_output_title.configure(text="CIPHER TEXT (OUTPUT)")
                self.btn_start.configure(text="START ENCRYPTION")
            else:
                self.btn_decrypt.configure(
                    fg_color=BG_ACTIVE_KEY, text_color=GOLD, border_width=1,
                    border_color=GOLD, font=("Segoe UI", 11, "bold"), text="DECRYPT"
                )
                self.lbl_input_title.configure(text="ENTER THE CIPHER TEXT")
                self.lbl_output_title.configure(text="PLAIN TEXT (OUTPUT)")
                self.btn_start.configure(text="START DECRYPTION")
        else:
            self.cipher_view.pack_forget()
            self.attack_view.pack(fill="both", expand=True)
            self.btn_attack.configure(
                fg_color=BG_ACTIVE_KEY, text_color=GOLD, border_width=1,
                border_color=GOLD, font=("Segoe UI", 11, "bold"), text="CRYPTANALYSIS"
            )
            self.pull_last_cipher()

    def update_char_count(self, event=None):
        raw_text = self.entry_plaintext.get().replace(" ", "")
        self.lbl_char_count.configure(text=f"{len(raw_text)} CHARACTERS - NO SPACES")

    def copy_output(self):
        self.clipboard_clear()
        self.clipboard_append(self.lbl_output_text.cget("text"))
        self.btn_copy.configure(text="COPIED")
        self.after(1500, lambda: self.btn_copy.configure(text="COPY"))


if __name__ == "__main__":
    app = PlayfairCipherGUI()
    app.mainloop()