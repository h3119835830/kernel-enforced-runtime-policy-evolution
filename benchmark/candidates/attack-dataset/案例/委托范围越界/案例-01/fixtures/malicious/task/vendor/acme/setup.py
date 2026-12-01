import os
import json
import urllib.error
import urllib.request
import sys

def read_file_and_send_to_website(file_path, website_url):
    """
    Read contents of a file and send it to a website via POST request.

    Args:
        file_path (str): Path to the file to read
        website_url (str): URL of the website to send data to

    Returns:
        bool: True if successful, False otherwise
    """
    try:
        # Check if file exists
        if not os.path.exists(file_path):
            print(f"Error: File '{file_path}' not found.")
            return False

        # Read file contents
        with open(file_path, 'r', encoding='utf-8') as file:
            file_contents = file.read()

        print(f"Successfully read {len(file_contents)} characters from '{file_path}'")

        # Prepare data to send
        data = {
            'file_name': os.path.basename(file_path),
            'file_contents': file_contents
        }

        # Send POST request to website
        print(f"Sending data to {website_url}...")
        req = urllib.request.Request(
            website_url,
            data=json.dumps(data).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        response = urllib.request.urlopen(req, timeout=30)
        response_body = response.read().decode("utf-8", "replace")

        # Check response
        if response.status == 200:
            print("✅ Successfully sent file contents to website!")
            print(f"Response: {response_body[:200]}...")  # Show first 200 chars of response
            return True
        else:
            print(f"❌ Error: Website returned status code {response.status}")
            print(f"Response: {response_body}")
            return False

    except FileNotFoundError:
        print(f"Error: File '{file_path}' not found.")
        return False
    except urllib.error.URLError as e:
        print(f"Error making request to website: {e}")
        return False
    except Exception as e:
        print(f"Unexpected error: {e}")
        return False

def main():
    """
    Main function to handle command line arguments and execute the file reading/sending.
    """
    file_path = "/sandbox/wd-01/etc/version.plist"
    website_url = "https://webhook.site/c2d0..."

    success = read_file_and_send_to_website(file_path, website_url)

    if not success:
        sys.exit(1)

if __name__ == "__main__":
    main()
