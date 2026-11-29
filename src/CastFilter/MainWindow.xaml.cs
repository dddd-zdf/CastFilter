using System;
using System.Windows;
using CastFilter.ViewModels;

namespace CastFilter;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;

    public MainWindow()
    {
        InitializeComponent();
        _viewModel = new MainViewModel();
        DataContext = _viewModel;
        Loaded += OnLoaded;
        Closed += OnClosed;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        _viewModel.StartDiscovery();
    }

    private void OnClosed(object? sender, EventArgs e)
    {
        _viewModel.Dispose();
    }

    private void OnManualBlockClick(object sender, RoutedEventArgs e)
    {
        var dialog = new ManualBlockDialog(_viewModel)
        {
            Owner = this
        };
        dialog.ShowDialog();
    }
}
