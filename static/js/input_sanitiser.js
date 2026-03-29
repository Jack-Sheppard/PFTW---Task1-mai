
// Does not get used due to my already paramisised queiry.. Here since required.
function sanitiseInput(inputId, messageId) {
    const input = document.getElementById(inputId);
    const message = document.getElementById(messageId);

    input.addEventListener('input', function() {

        const pattern = /^[a-zA-Z0-9@._\-]*$/;

        if (!pattern.test(input.value)) {
            message.textContent = "Input contains invalid characters!";
            input.value = input.value.replace(/[^a-zA-Z0-9@._\-]/g, '');
        } else {
            message.textContent = '';
        }
    });
}