// Prevent console window in addition to Slint window in Windows release builds when, e.g., starting the app via file manager. Ignored on other platforms.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::cell::RefCell;
use std::error::Error;
use std::rc::Rc;

mod db;
mod state;

use state::{AppState, UnlockError};
use zeroize::Zeroizing;

// Slint UI framework integration: modules are generated from .slint files.
slint::include_modules!();

fn main() -> Result<(), Box<dyn Error>> {
    let _ = env_logger::try_init();

    let app_state = match AppState::new() {
        Ok(s) => Rc::new(RefCell::new(s)),
        Err(e) => return Err(Box::new(e)),
    };

    let ui = match AppWindow::new() {
        Ok(u) => u,
        Err(e) => return Err(Box::new(e)),
    };

    ui.set_is_unlocked(false);
    ui.set_vault_needs_creation(
        app_state.borrow().vault_needs_creation().unwrap_or(true),
    );
    ui.set_error_message("".into());

    ui.on_submit_password({
        let ui_handle = ui.as_weak();
        let app_state = Rc::clone(&app_state);
        move |password: slint::SharedString| {
            let ui = ui_handle.unwrap();
            // Use Zeroizing for sensitive input to ensure it is wiped from memory.
            let pwd = Zeroizing::new(password.to_string());
            ui.set_password_input("".into());

            let needs_creation = ui.get_vault_needs_creation();

            let res = if needs_creation {
                app_state
                    .borrow_mut()
                    .init_vault(pwd.as_str())
                    .map_err(UnlockError::Db)
            } else {
                app_state.borrow_mut().unlock(pwd.as_str())
            };

            match res {
                Ok(()) => {
                    ui.set_error_message("".into());
                    ui.set_vault_needs_creation(false);
                    ui.set_is_unlocked(true);
                    let _ = reload_notes(&ui, &app_state);
                }
                Err(UnlockError::WrongPassword) => {
                    ui.set_error_message("Invalid password".into());
                }
                Err(_) => {
                    ui.set_error_message("A required operation failed.".into());
                }
            }
        }
    });

    ui.on_lock({
        let ui_handle = ui.as_weak();
        let app_state = Rc::clone(&app_state);
        move || {
            let ui = ui_handle.unwrap();
            app_state.borrow_mut().lock();
            ui.set_is_unlocked(false);
            ui.set_notes(slint::ModelRc::from(Rc::new(slint::VecModel::from(vec![]))));
            ui.set_note_title("".into());
            ui.set_content("".into());
            ui.set_editing_note_id(-1);
        }
    });

    ui.on_save({
        let ui_handle = ui.as_weak();
        let app_state = Rc::clone(&app_state);
        move || {
            let ui = ui_handle.unwrap();
            let title = ui.get_note_title().to_string();
            let content = ui.get_content().to_string();
            let editing_id = ui.get_editing_note_id();

            {
                let state = app_state.borrow();
                if editing_id >= 0 {
                    if state.update_note(editing_id as i64, &title, &content).is_err() {
                        ui.set_error_message("Failed to save note.".into());
                        return;
                    }
                } else if state.save_note(&title, &content).is_err() {
                    ui.set_error_message("Failed to save note.".into());
                    return;
                }
            }

            ui.set_error_message("".into());
            let _ = reload_notes(&ui, &app_state);

            ui.set_note_title("".into());
            ui.set_content("".into());
            ui.set_editing_note_id(-1);
        }
    });

    ui.on_edit_note({
        let ui_handle = ui.as_weak();
        move |id, title, content| {
            let ui = ui_handle.unwrap();
            ui.set_note_title(title.into());
            ui.set_content(content.into());
            ui.set_editing_note_id(id);
        }
    });

    ui.on_delete_note({
        let ui_handle = ui.as_weak();
        let app_state = Rc::clone(&app_state);
        move |id| {
            let ui = ui_handle.unwrap();
            let editing_id = ui.get_editing_note_id();
            {
                let state = app_state.borrow();
                if state.delete_note(id as i64).is_err() {
                    ui.set_error_message("Failed to delete note.".into());
                    return;
                }
            }
            ui.set_error_message("".into());
            if editing_id == id {
                ui.set_note_title("".into());
                ui.set_content("".into());
                ui.set_editing_note_id(-1);
            }
            let _ = reload_notes(&ui, &app_state);
        }
    });

    ui.on_new_note({
        let ui_handle = ui.as_weak();
        move || {
            let ui = ui_handle.unwrap();
            ui.set_note_title("".into());
            ui.set_content("".into());
            ui.set_editing_note_id(-1);
        }
    });

    ui.run()?;

    Ok(())
}

fn reload_notes(ui: &AppWindow, app_state: &Rc<RefCell<AppState>>) -> Result<(), Box<dyn Error>> {
    let state = app_state.borrow();
    let notes = state.list_notes()?;
    let slint_notes: Vec<Note> = notes
        .into_iter()
        .map(|n| Note {
            id: n.id as i32,
            title: n.title.into(),
            content: n.content.into(),
        })
        .collect();
    ui.set_notes(slint::ModelRc::from(Rc::new(slint::VecModel::from(slint_notes))));
    Ok(())
}
