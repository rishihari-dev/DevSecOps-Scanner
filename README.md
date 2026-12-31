# DevSecOps-Scanner
10/24- Initial goal: Python program that can scan a small sample for vulnerabilities or suspicious code

11/7 Committed a Python program that converted JSON and CSV files into python dictionaries. Realized there was no organization or labeling of file lines, so pivoted into a one file reader that just stores lines across various file types in a dictionary. Will add .csv or .json capabilities in future commit.

11/20 - scanner.py can now detect suspicious activity when given a csv login report file. 
When the find_suspicious_activity method is called, events are iterated and added to an alter dictionary if/when a red flag is found. The alter summary of necessary info is then returned. 
Problems that occurred in this stage of the project: had difficulty deciding what the general red flag would be. Decided on 5 logins within 5 mins to decrease the probability for human errors with logging in. 

12/24 - Implemented a parser for a JSON format. scanner.py now has the ability to simplify events into a single generic dictionary that can be used to detect suspicious logins.

12/31 - Scanner passes all tests. Can now detect suspicious activity in json and csv logs, the initial DevSecOps-Scanner version 1 is complete. Next goal is to implement a research aspect to this project, based on hypothesis and conditions. 
