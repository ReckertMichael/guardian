#!/usr/bin/python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: GPL-3.0-only
#
# Wächter - security checker with a GUI for Linux
# Copyright (C) 2026 the authors of Wächter
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public
# License, version 3, as published by the Free Software Foundation.
#
# This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied
# warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License along with this program. If not, see
# <https://www.gnu.org/licenses/>. The program also shows it under Help > About.
"""Startdatei. Das Programm selbst liegt im Ordner waechter daneben."""
import os
import sys

if os.geteuid() == 0:
    sys.dont_write_bytecode = True  # als root keine Dateien im Ordner eines Benutzers anlegen
sys.path.append(os.path.dirname(os.path.realpath(__file__)))  # ans Ende, damit nichts die Module von Python verdeckt

from waechter.main import main  # noqa: E402

if __name__ == "__main__":
    main()
