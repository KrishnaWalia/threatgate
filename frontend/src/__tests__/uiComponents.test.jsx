import { render, screen, fireEvent } from '@testing-library/react';
import StatCard from '../components/StatCard';
import Tabs from '../components/ui/Tabs';
import Modal from '../components/ui/Modal';
import CategoryChart from '../components/CategoryChart';
import TimelineChart from '../components/TimelineChart';
import { ToastProvider, useToast } from '../context/ToastContext';

function ToastTrigger() {
  const { addToast } = useToast();
  return (
    <button type="button" onClick={() => addToast('Rule saved!', 'success', 0)}>
      Trigger Toast
    </button>
  );
}

describe('UI Components: Dashboard & Syllabus Primitives', () => {
  test('StatCard renders label, value, and hint', () => {
    render(<StatCard label="Blocked" value={240} hint="48.0% block rate" />);
    expect(screen.getByText('Blocked')).toBeInTheDocument();
    expect(screen.getByText('240')).toBeInTheDocument();
    expect(screen.getByText('48.0% block rate')).toBeInTheDocument();
  });

  test('Tabs switches active tab and displays counts', () => {
    const onChange = jest.fn();
    const tabs = [
      { id: 'all', label: 'All', count: 32 },
      { id: 'sqli', label: 'SQLi', count: 11 },
    ];
    render(<Tabs tabs={tabs} activeTab="all" onChange={onChange} />);
    expect(screen.getByRole('tab', { name: /All/i })).toHaveAttribute('aria-selected', 'true');
    fireEvent.click(screen.getByRole('tab', { name: /SQLi/i }));
    expect(onChange).toHaveBeenCalledWith('sqli');
  });

  test('Modal locks body scroll and closes on Escape key (DOM manipulation)', () => {
    const onClose = jest.fn();
    const { unmount } = render(
      <Modal open title="Confirm Action" onClose={onClose}>
        <p>Modal content</p>
      </Modal>
    );
    expect(screen.getByRole('dialog', { name: 'Confirm Action' })).toBeInTheDocument();
    expect(document.body.style.overflow).toBe('hidden');

    fireEvent.keyDown(document, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);

    unmount();
    expect(document.body.style.overflow).toBe('');
  });

  test('ToastProvider displays and dismisses toast notifications', () => {
    render(
      <ToastProvider>
        <ToastTrigger />
      </ToastProvider>
    );
    fireEvent.click(screen.getByText('Trigger Toast'));
    expect(screen.getByText('Rule saved!')).toBeInTheDocument();

    fireEvent.click(screen.getByLabelText('Dismiss notification'));
    expect(screen.queryByText('Rule saved!')).not.toBeInTheDocument();
  });

  test('Pure-SVG CategoryChart and TimelineChart render telemetry cleanly', () => {
    render(
      <>
        <CategoryChart data={[{ category: 'sqli', count: 12 }, { category: 'xss', count: 5 }]} />
        <TimelineChart data={[{ bucket: '14:01', allowed: 10, blocked: 4 }, { bucket: '14:02', allowed: 8, blocked: 6 }]} />
      </>
    );
    expect(screen.getByText('SQLi')).toBeInTheDocument();
    expect(screen.getByText('XSS')).toBeInTheDocument();
    expect(screen.getByText(/Allowed vs. blocked/i)).toBeInTheDocument();
  });
});
