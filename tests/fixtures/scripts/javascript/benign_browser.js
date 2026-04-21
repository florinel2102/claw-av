async function loadUsers() {
  const response = await fetch("/api/users");
  return response.json();
}

document.addEventListener("click", () => console.log("hello"));
